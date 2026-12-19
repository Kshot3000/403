//! Admission for a decoded start with independently pinned image evidence.
//! No path opens, process enumeration, logging or native subscription.
use super::{Error, Fields, Instance, ProcessPairs, Record, Signature, Submit};
use crate::etw_collector::authenticode::FileIdentity;

// Never use the telemetry PID to reopen a process. Compare the original
// borrowed process and file against the event on both sides of verification.
struct Observation<'a> {
    pid: u32,
    created: u64,
    process_name: &'a [u16],
    file_name: &'a [u16],
}

impl Observation<'_> {
    fn matches(&self, instance: Instance, path: &str) -> bool {
        self.pid != 0
            && self.pid == instance.pid
            && Fields(&self.created.to_le_bytes()).time() == Ok(instance.created)
            && !self.process_name.is_empty()
            && self.process_name.len() <= 4096
            && self.process_name == self.file_name
            && !self.process_name.contains(&0)
            && self.process_name.iter().copied().eq(path.encode_utf16())
    }
}

impl ProcessPairs {
    fn bind_start(
        &mut self,
        record: Record,
        original: Instance,
        identity: FileIdentity,
        mut observe: impl FnMut(Instance, &str) -> Result<bool, Error>,
        verify: impl FnOnce(FileIdentity) -> Signature,
    ) -> Result<Submit, Error> {
        let Record::Start {
            instance,
            image_path,
            parent_pid,
        } = record
        else {
            return Err(Error::Mismatch);
        };
        if instance != original || !observe(original, &image_path)? {
            return Err(Error::Mismatch);
        }
        if !matches!(verify(identity), Signature::Verified) {
            return Err(Error::Unverified);
        }
        if !observe(original, &image_path)? {
            return Err(Error::Mismatch);
        }
        // Only the decoded record and its verified status enter the queue.
        self.admit_start(instance, parent_pid, image_path, Signature::Verified)
    }

    /// Serialized blocking worker only. The caller must retain the original
    /// local image pin (deny write/delete sharing) and process handle, and
    /// supply their independently captured instance and file ID. A fresh
    /// open by name or a sequence copied from this event is insufficient.
    /// Only exact native paths are supported. Aliases fail closed.
    #[cfg(windows)]
    pub fn start_pinned(
        &mut self,
        record: Record,
        original: Instance,
        identity: FileIdentity,
        process: std::os::windows::io::BorrowedHandle<'_>,
        file: &std::fs::File,
        cache: &mut crate::etw_collector::authenticode::EmbeddedCache,
    ) -> Result<Submit, Error> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::FILETIME,
            Storage::FileSystem::{GetFinalPathNameByHandleW, VOLUME_NAME_NT},
            System::Threading::{
                GetProcessId, GetProcessTimes, QueryFullProcessImageNameW, PROCESS_NAME_NATIVE,
            },
        };
        let handle = process.as_raw_handle();
        let mut names = vec![0u16; 2 * 4097];
        self.bind_start(
            record,
            original,
            identity,
            |instance, path| {
                let [mut created, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
                let (image, pinned) = names.split_at_mut(4097);
                let mut n = image.len() as u32;
                // SAFETY: borrowed handles live throughout this synchronous call.
                // Each FILETIME output is distinct. Buffer lengths are in WCHARs.
                let (pid, m) = unsafe {
                    let pid = GetProcessId(handle);
                    if pid == 0
                        || GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user)
                            == 0
                        || QueryFullProcessImageNameW(
                            handle,
                            PROCESS_NAME_NATIVE,
                            image.as_mut_ptr(),
                            &mut n,
                        ) == 0
                    {
                        return Err(Error::Unverified);
                    }
                    (
                        pid,
                        GetFinalPathNameByHandleW(
                            file.as_raw_handle(),
                            pinned.as_mut_ptr(),
                            pinned.len() as u32,
                            VOLUME_NAME_NT,
                        ),
                    )
                };
                if n == 0 || n as usize >= image.len() || m == 0 || m as usize >= pinned.len() {
                    return Err(Error::Unverified);
                }
                Ok(Observation {
                    pid,
                    created: (u64::from(created.dwHighDateTime) << 32)
                        | u64::from(created.dwLowDateTime),
                    process_name: &image[..n as usize],
                    file_name: &pinned[..m as usize],
                }
                .matches(instance, path))
            },
            |id| cache.verify_pinned(file, id),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{etw_collector::ingress, SharedProcessTreeGraph};
    use tokio::sync::mpsc;

    const PATH: &str = r"\Device\HarddiskVolume3\Synthetic\Demo🌙.exe";
    const TIME: u64 = 133_485_408_000_000_001;
    const ID: FileIdentity = FileIdentity {
        volume: 3,
        id: [9; 16],
    };

    fn instance() -> Instance {
        Instance {
            pid: 42,
            created: chrono::DateTime::from_timestamp(1_704_067_200, 100).unwrap(),
            sequence: Some(7),
        }
    }

    fn start() -> Record {
        Record::Start {
            instance: instance(),
            parent_pid: 4,
            image_path: PATH.into(),
        }
    }

    #[test]
    fn observation_requires_exact_names_pid_and_filetime() {
        let name: Vec<_> = PATH.encode_utf16().collect();
        let mut obs = Observation {
            pid: 42,
            created: TIME,
            process_name: &name,
            file_name: &name,
        };
        assert!(obs.matches(instance(), PATH));
        assert!(!obs.matches(instance(), "Demo🌙.exe"));
        obs.pid = 43;
        assert!(!obs.matches(instance(), PATH));
        obs.pid = 42;
        obs.created += 1;
        assert!(!obs.matches(instance(), PATH));
        obs.created = TIME;
        obs.file_name = &name[1..];
        assert!(!obs.matches(instance(), PATH));
        obs.file_name = &[65, 0, 66];
        obs.process_name = obs.file_name;
        assert!(!obs.matches(instance(), "A\0B"));
    }

    #[test]
    fn stale_or_unavailable_identity_skips_verification() {
        let (input, _worker, stats) = ingress::channel();
        let mut pairs = ProcessPairs::new(input);
        for sequence in [None, Some(8)] {
            let other = Instance {
                sequence,
                ..instance()
            };
            assert_eq!(
                pairs.bind_start(start(), other, ID, |_, _| panic!(), |_| panic!()),
                Err(Error::Mismatch)
            );
        }
        assert_eq!(
            pairs.bind_start(
                start(),
                instance(),
                ID,
                |_, _| Err(Error::Unverified),
                |_| panic!()
            ),
            Err(Error::Unverified)
        );
        assert_eq!(
            pairs.bind_start(start(), instance(), ID, |_, _| Ok(false), |_| panic!()),
            Err(Error::Mismatch)
        );
        assert_eq!(stats.starts().submitted, 0);
        assert!(pairs.active.is_empty());
    }

    #[test]
    fn inconclusive_or_changed_evidence_cannot_admit_a_start() {
        let (input, _worker, stats) = ingress::channel();
        let mut pairs = ProcessPairs::new(input);
        for status in [Signature::Unsigned, Signature::Unknown] {
            assert_eq!(
                pairs.bind_start(start(), instance(), ID, |_, _| Ok(true), |_| status),
                Err(Error::Unverified)
            );
        }
        let mut samples = [true, false].into_iter();
        assert_eq!(
            pairs.bind_start(
                start(),
                instance(),
                ID,
                |_, _| Ok(samples.next().unwrap()),
                |_| Signature::Verified
            ),
            Err(Error::Mismatch)
        );
        assert_eq!(stats.starts().submitted, 0);
        assert!(pairs.active.is_empty());
    }

    #[tokio::test]
    async fn stable_binding_flows_through_the_ordered_worker() {
        let (input, worker, stats) = ingress::channel();
        let mut pairs = ProcessPairs::new(input);
        let name: Vec<_> = PATH.encode_utf16().collect();
        let mut reads = 0;
        let result = pairs.bind_start(
            start(),
            instance(),
            ID,
            |key, path| {
                reads += 1;
                Ok(Observation {
                    pid: 42,
                    created: TIME,
                    process_name: &name,
                    file_name: &name,
                }
                .matches(key, path))
            },
            |id| {
                assert!(id == ID);
                Signature::Verified
            },
        );
        assert_eq!(reads, 2);
        assert_eq!(result, Ok(Submit::Queued));
        drop(pairs);
        let (tx, mut rx) = mpsc::channel(1);
        worker
            .run(&SharedProcessTreeGraph::new(), &tx)
            .await
            .unwrap();
        let event = rx.try_recv().unwrap();
        assert!(event.process.is_signed);
        assert_eq!(event.process.image_path, PATH);
        assert_eq!(event.timestamp_utc, instance().created);
        assert_eq!(stats.starts().forwarded, 1);
    }
}
