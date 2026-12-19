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
use std::collections::HashMap;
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
    connections: HashMap<u64, tcpip::Endpoint>,
    names: HashMap<u64, String>,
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

    fn remember_name(&mut self, key: u64, name: String) -> Result<(), Error> {
        if key == 0 {
            return Ok(());
        }
        if !self.names.contains_key(&key) && self.names.len() >= MAX_TRACKED {
            return Err(Error::Capacity);
        }
        self.names.insert(key, name);
        Ok(())
    }

    fn remember_connect(&mut self, tcb: u64, endpoint: tcpip::Endpoint) -> Result<(), Error> {
        if tcb == 0 {
            return Err(Error::Malformed);
        }
        if !self.connections.contains_key(&tcb) && self.connections.len() >= MAX_TRACKED {
            return Err(Error::Capacity);
        }
        self.connections.insert(tcb, endpoint);
        Ok(())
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
                        file_object,
                        file_name,
                    } => self.remember_name(*file_object, file_name.clone())?,
                    kernel_file::Record::Rename {
                        file_object,
                        file_key,
                        path: Some(path),
                    } => {
                        self.remember_name(*file_object, path.clone())?;
                        self.remember_name(*file_key, path.clone())?;
                    }
                    _ => {}
                }
                Ok(Decoded::File(record))
            }
            GUID_TCPIP => {
                let record = tcpip::decode(provider, id, version, data).map_err(Self::map_tcp)?;
                if let tcpip::Record::Connect { tcb, endpoint, .. } = &record {
                    self.remember_connect(*tcb, endpoint.clone())?;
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

    fn resolve_send(&self, tcb: u64) -> Result<tcpip::Endpoint, Error> {
        self.connections.get(&tcb).cloned().ok_or(Error::Unresolved)
    }

    /// Convert a decoded record into a schema-shaped telemetry event and
    /// update the process-tree metrics the guardrails consume.
    pub fn normalize(
        &mut self,
        graph: &mut ProcessTreeGraph,
        decoded: Decoded,
        ctx: Context<'_>,
    ) -> Result<TelemetryEvent, Error> {
        let mut process = ctx.process;
        process.lineage = graph.lineage(process.pid);
        let (event_type, timestamp, network_detail, script_detail) = match decoded {
            Decoded::Process(ProcessRecord::Start {
                pid,
                parent_pid,
                image_path,
                created,
            }) => {
                if pid != process.pid {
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
                let Some(node) = graph.get(pid) else {
                    return Err(Error::Mismatch);
                };
                if node.started_at != created {
                    return Err(Error::Mismatch);
                }
                graph.record_process_stop(pid, exit);
                (EventType::ProcessStop, exit, None, None)
            }
            Decoded::File(kernel_file::Record::Create { .. }) => {
                graph.record_file_write(process.pid, 0.0, ctx.timestamp);
                (EventType::FileWriteBurst, ctx.timestamp, None, None)
            }
            Decoded::File(kernel_file::Record::Write { .. }) => {
                let entropy = ctx.sample.map(kernel_file::written_entropy).unwrap_or(0.0);
                graph.record_file_write(process.pid, entropy, ctx.timestamp);
                (EventType::FileWriteBurst, ctx.timestamp, None, None)
            }
            Decoded::File(kernel_file::Record::Rename { .. }) => {
                graph.record_file_rename(process.pid, ctx.timestamp);
                (EventType::FileWriteBurst, ctx.timestamp, None, None)
            }
            Decoded::Tcp(tcpip::Record::Connect { pid, endpoint, .. }) => {
                if pid.is_some_and(|value| value != process.pid) {
                    return Err(Error::Mismatch);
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
            Decoded::Tcp(tcpip::Record::Send { tcb, bytes }) => {
                let endpoint = self.resolve_send(tcb)?;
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
}
