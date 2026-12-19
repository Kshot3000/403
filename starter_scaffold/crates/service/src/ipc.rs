//! Service-side IPC request handling and Windows Named Pipe transport.
//!
//! Framing is length-prefixed JSON from `common::ipc`. Live `\\.\pipe\403Ipc`
//! serving is `#[cfg(windows)]`-gated and requires a Windows 10/11 VM.

use crate::baseline::BaselineStore;
use crate::runtime::{receipt_from_record, ServiceRuntime, SharedRuntime};
use anyhow::{Context, Result};
use chrono::Utc;
use common::{
    read_frame, write_frame, ContainmentAction, ContainmentLedgerRecord, ContainmentLedgerStatus,
    IpcRequest, IpcResponse, IpcRollbackError, IPC_PIPE_NAME, SERVICE_NAME,
};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

/// Shared store handle used by older call sites that only need baseline reads.
pub type SharedBaselineStore = Arc<Mutex<BaselineStore>>;

/// Dispatches one request against the service runtime.
pub fn handle_request(runtime: &mut ServiceRuntime, request: IpcRequest) -> IpcResponse {
    match request {
        IpcRequest::Ping => IpcResponse::Pong {
            service_name: SERVICE_NAME.to_string(),
        },
        IpcRequest::GetStatus => match status_response(&runtime.store) {
            Ok(response) => response,
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::ListAlerts { limit } => match runtime.store.list_alerts(limit.max(1)) {
            Ok(alerts) => IpcResponse::Alerts { alerts },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::ListQuarantine => match runtime.store.list_quarantine() {
            Ok(entries) => IpcResponse::Quarantine { entries },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::ListContainmentActions { limit } => {
            match runtime.store.list_containment_actions(limit.max(1)) {
                Ok(actions) => IpcResponse::ContainmentActions { actions },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IpcRequest::RollbackContainment { action_id } => rollback_action(runtime, &action_id, None),
        IpcRequest::ResumeProcess { action_id } => rollback_action(
            runtime,
            &action_id,
            Some(ContainmentAction::SuspendProcessTree),
        ),
        IpcRequest::RemoveFirewallRule { action_id } => rollback_action(
            runtime,
            &action_id,
            Some(ContainmentAction::BlockOutboundIp),
        ),
        IpcRequest::RestoreQuarantine { action_id } => {
            rollback_action(runtime, &action_id, Some(ContainmentAction::QuarantineFile))
        }
    }
}

fn status_response(store: &BaselineStore) -> Result<IpcResponse> {
    let now = Utc::now();
    Ok(IpcResponse::Status {
        service_name: SERVICE_NAME.to_string(),
        learning_mode: store.is_learning_mode(now)?,
        learning_remaining_secs: store.learning_remaining_secs(now)?,
        alert_count: store.alert_count()?,
    })
}

fn rollback_action(
    runtime: &mut ServiceRuntime,
    action_id: &str,
    expected: Option<ContainmentAction>,
) -> IpcResponse {
    match rollback_action_inner(runtime, action_id, expected) {
        Ok(action) => IpcResponse::ContainmentRolledBack { action },
        Err(error) => IpcResponse::RollbackRejected { error },
    }
}

fn rollback_action_inner(
    runtime: &mut ServiceRuntime,
    action_id: &str,
    expected: Option<ContainmentAction>,
) -> std::result::Result<ContainmentLedgerRecord, IpcRollbackError> {
    let record = runtime
        .store
        .get_containment_action(action_id)
        .map_err(|err| rollback_error(Some(action_id), "store_error", err.to_string()))?
        .ok_or_else(|| {
            rollback_error(
                Some(action_id),
                "unknown_action",
                format!("unknown containment action id {action_id}"),
            )
        })?;

    if record.status == ContainmentLedgerStatus::RolledBack {
        return Err(rollback_error(
            Some(action_id),
            "already_rolled_back",
            format!("action {action_id} was already rolled back"),
        ));
    }

    if let Some(expected) = expected {
        if record.action_kind != expected {
            return Err(rollback_error(
                Some(action_id),
                "kind_mismatch",
                format!(
                    "action {action_id} is {:?}, expected {:?}",
                    record.action_kind, expected
                ),
            ));
        }
    }

    if runtime.engine.receipt(action_id).is_none() {
        let receipt = receipt_from_record(&record)
            .map_err(|err| rollback_error(Some(action_id), "invalid_handle", err.to_string()))?;
        runtime.engine.remember_receipt(receipt);
    }

    match runtime.engine.rollback(action_id) {
        Ok(_) => {
            if let Some(vault_id) = record.vault_id.as_deref() {
                let vault_path = runtime
                    .engine
                    .vault()
                    .root()
                    .join(format!("{vault_id}.bin"))
                    .to_string_lossy()
                    .into_owned();
                let _ = runtime.store.mark_quarantine_restored(&vault_path);
            }
            runtime
                .store
                .mark_containment_rolled_back(action_id, Utc::now())
                .map_err(|err| rollback_error(Some(action_id), "store_error", err.to_string()))
        }
        Err(err) => {
            let message = err.to_string();
            let _ = runtime
                .store
                .mark_containment_rollback_error(action_id, &message);
            let code = if message.contains("already rolled back") {
                "already_rolled_back"
            } else if message.contains("unknown containment action") {
                "unknown_action"
            } else {
                "rollback_failed"
            };
            Err(rollback_error(Some(action_id), code, message))
        }
    }
}

fn rollback_error(action_id: Option<&str>, code: &str, message: String) -> IpcRollbackError {
    IpcRollbackError {
        action_id: action_id.map(ToString::to_string),
        code: code.to_string(),
        message,
    }
}

/// Reads one request frame, handles it, and writes one response frame.
pub fn serve_one<S: Read + Write>(stream: &mut S, runtime: &mut ServiceRuntime) -> Result<()> {
    let request: IpcRequest = read_frame(stream).context("failed to read IPC request")?;
    let response = handle_request(runtime, request);
    write_frame(stream, &response).context("failed to write IPC response")?;
    Ok(())
}

/// Serves framed requests from a shared runtime until the stream ends.
pub fn serve_stream<S: Read + Write>(stream: &mut S, runtime: &SharedRuntime) -> Result<()> {
    loop {
        let request: IpcRequest = match read_frame(stream) {
            Ok(request) => request,
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err).context("failed to read IPC request"),
        };
        let response = {
            let mut guard = runtime
                .lock()
                .map_err(|_| anyhow::anyhow!("service runtime lock poisoned"))?;
            handle_request(&mut guard, request)
        };
        write_frame(stream, &response).context("failed to write IPC response")?;
    }
}

/// Starts the Windows Named Pipe server on [`IPC_PIPE_NAME`].
///
/// Requires a Windows 10/11 VM. Linux builds compile a stub that returns an error
/// if called.
pub async fn start_ipc_server(runtime: SharedRuntime) -> Result<()> {
    #[cfg(windows)]
    {
        windows_pipe::serve(runtime).await
    }
    #[cfg(not(windows))]
    {
        let _ = runtime;
        tracing::info!(
            pipe = IPC_PIPE_NAME,
            "Named pipe transport is Windows-only; IPC framing remains available for local tests"
        );
        Ok(())
    }
}

#[cfg(windows)]
mod windows_pipe {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ServerOptions;

    pub async fn serve(runtime: SharedRuntime) -> Result<()> {
        tracing::info!(pipe = IPC_PIPE_NAME, "Starting 403 Named Pipe server");
        loop {
            let server = ServerOptions::new()
                .first_pipe_instance(false)
                .create(IPC_PIPE_NAME)
                .with_context(|| format!("failed to create named pipe {IPC_PIPE_NAME}"))?;
            server
                .connect()
                .await
                .context("named pipe client connect failed")?;
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move {
                if let Err(err) = serve_connected(server, runtime).await {
                    tracing::warn!("IPC client session ended: {err:?}");
                }
            });
        }
    }

    async fn serve_connected(
        mut pipe: tokio::net::windows::named_pipe::NamedPipeServer,
        runtime: SharedRuntime,
    ) -> Result<()> {
        loop {
            let request: IpcRequest = match read_frame_async(&mut pipe).await {
                Ok(request) => request,
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(err) => return Err(err).context("failed to read named pipe request"),
            };
            let response = {
                let mut guard = runtime
                    .lock()
                    .map_err(|_| anyhow::anyhow!("service runtime lock poisoned"))?;
                handle_request(&mut guard, request)
            };
            write_frame_async(&mut pipe, &response).await?;
        }
    }

    async fn write_frame_async<W, T>(writer: &mut W, value: &T) -> std::io::Result<()>
    where
        W: AsyncWriteExt + Unpin,
        T: serde::Serialize,
    {
        let mut buf = Vec::new();
        write_frame(&mut buf, value)?;
        writer.write_all(&buf).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn read_frame_async<R, T>(reader: &mut R) -> std::io::Result<T>
    where
        R: AsyncReadExt + Unpin,
        T: serde::de::DeserializeOwned,
    {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let len = u32::from_le_bytes(len_buf);
        if len == 0 || len > common::IPC_MAX_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid IPC frame length {len}"),
            ));
        }
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload).await?;
        let mut framed = Vec::with_capacity(4 + payload.len());
        framed.extend_from_slice(&len_buf);
        framed.extend_from_slice(&payload);
        read_frame(&mut framed.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::NewAlert;
    use crate::pipeline::{block_outbound_ip, process_event, quarantine_file, PipelineObservation};
    use crate::runtime::ServiceRuntime;
    use chrono::TimeZone;
    use common::{
        ContainmentAction, EventType, IntegrityLevel, IpcRequest, IpcResponse, ProcessInfo,
        TelemetryEvent,
    };
    use containment::{MockProcess, ProcessController};
    use std::fs;
    use std::io::Cursor;
    use uuid::Uuid;

    fn temp_vault() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("403-ipc-{}", Uuid::new_v4().simple()))
    }

    fn runtime_with_learning() -> (std::path::PathBuf, ServiceRuntime) {
        let vault = temp_vault();
        let runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        runtime
            .store
            .ensure_learning_mode_started(Utc::now())
            .unwrap();
        (vault, runtime)
    }

    fn sample_event(pid: u32, name: &str, path: &str) -> TelemetryEvent {
        TelemetryEvent {
            event_id: Uuid::new_v4(),
            timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 19, 4, 0, 0).unwrap(),
            event_type: EventType::FileWriteBurst,
            process: ProcessInfo {
                pid,
                ppid: 1000,
                image_name: name.to_string(),
                image_path: path.to_string(),
                command_line: Some(name.to_string()),
                sha256: Some("d".repeat(64)),
                is_signed: false,
                signer_name: None,
                integrity_level: Some(IntegrityLevel::Medium),
                lineage: vec!["explorer.exe".to_string(), name.to_string()],
            },
            metrics_window_60s: None,
            network_detail: None,
            script_detail: None,
        }
    }

    #[test]
    fn ping_roundtrip_over_memory_stream() {
        let (vault, mut runtime) = runtime_with_learning();
        let mut request_bytes = Vec::new();
        write_frame(&mut request_bytes, &IpcRequest::Ping).unwrap();
        let mut duplex = Duplex::new(request_bytes);
        serve_one(&mut duplex, &mut runtime).unwrap();
        let response: IpcResponse = read_frame(&mut Cursor::new(duplex.output)).unwrap();
        assert_eq!(
            response,
            IpcResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            }
        );
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn list_alerts_returns_inserted_rows() {
        let (vault, runtime) = runtime_with_learning();
        runtime
            .store
            .insert_alert(NewAlert {
                event_id: "550e8400-e29b-41d4-a716-446655440000",
                timestamp: Utc::now(),
                rule_id: "encoded_powershell_entropy",
                severity: "high",
                pid: Some(99),
                image_name: Some("powershell.exe"),
                summary: "encoded command",
                action_taken: ContainmentAction::LogOnly,
                learning_mode: true,
                fast_path_override: false,
            })
            .unwrap();
        let mut runtime = runtime;
        let response = handle_request(&mut runtime, IpcRequest::ListAlerts { limit: 5 });
        match response {
            IpcResponse::Alerts { alerts } => {
                assert_eq!(alerts.len(), 1);
                assert_eq!(alerts[0].rule_id, "encoded_powershell_entropy");
            }
            other => panic!("unexpected response {other:?}"),
        }
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn get_status_reports_learning_mode() {
        let (vault, mut runtime) = runtime_with_learning();
        match handle_request(&mut runtime, IpcRequest::GetStatus) {
            IpcResponse::Status {
                service_name,
                learning_mode,
                learning_remaining_secs,
                alert_count,
            } => {
                assert_eq!(service_name, SERVICE_NAME);
                assert!(learning_mode);
                assert!(learning_remaining_secs > 0);
                assert_eq!(alert_count, 0);
            }
            other => panic!("unexpected response {other:?}"),
        }
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn ransomware_suspend_rolls_back_over_ipc() {
        let (vault, mut runtime) = runtime_with_learning();
        runtime.engine.process_mut().insert(MockProcess {
            pid: 4242,
            parent_pid: 1000,
            image_name: "locker.exe".into(),
            image_path: r"C:\Users\Public\locker.exe".into(),
        });
        let event = sample_event(4242, "locker.exe", r"C:\Users\Public\locker.exe");
        let outcome = process_event(
            &mut runtime,
            &event,
            PipelineObservation {
                parent_image_name: None,
                mutation_count_3s: 64,
                avg_entropy_3s: 7.5,
                opened_lsass_handle: false,
                now: event.timestamp_utc,
            },
        )
        .unwrap();
        let action_id = outcome.containment.unwrap().action_id;
        assert!(runtime.engine.process().is_suspended(4242));

        match handle_request(
            &mut runtime,
            IpcRequest::ResumeProcess {
                action_id: action_id.clone(),
            },
        ) {
            IpcResponse::ContainmentRolledBack { action } => {
                assert_eq!(action.action_id, action_id);
                assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
            }
            other => panic!("unexpected response {other:?}"),
        }
        assert!(!runtime.engine.process().is_suspended(4242));

        match handle_request(
            &mut runtime,
            IpcRequest::RollbackContainment {
                action_id: action_id.clone(),
            },
        ) {
            IpcResponse::RollbackRejected { error } => {
                assert_eq!(error.code, "already_rolled_back");
            }
            other => panic!("unexpected response {other:?}"),
        }
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn quarantine_restore_roundtrip_over_ipc() {
        let (vault, mut runtime) = runtime_with_learning();
        runtime.engine.process_mut().insert(MockProcess {
            pid: 5252,
            parent_pid: 1000,
            image_name: "dropper.exe".into(),
            image_path: r"C:\Users\Public\dropper.exe".into(),
        });
        let source = vault
            .parent()
            .unwrap()
            .join(format!("403-ipc-src-{}.bin", Uuid::new_v4().simple()));
        fs::write(&source, b"quarantine-bytes").unwrap();
        let record = quarantine_file(
            &mut runtime,
            "evt-q",
            5252,
            "dropper.exe",
            r"C:\Users\Public\dropper.exe",
            source.to_str().unwrap(),
            Utc::now(),
        )
        .unwrap();
        assert!(!source.exists());
        assert_eq!(record.action_kind, ContainmentAction::QuarantineFile);
        assert!(record.vault_id.is_some());
        assert_eq!(runtime.store.list_quarantine().unwrap().len(), 1);

        match handle_request(
            &mut runtime,
            IpcRequest::RestoreQuarantine {
                action_id: record.action_id.clone(),
            },
        ) {
            IpcResponse::ContainmentRolledBack { action } => {
                assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
            }
            other => panic!("unexpected response {other:?}"),
        }
        assert_eq!(fs::read(&source).unwrap(), b"quarantine-bytes");
        assert!(runtime.store.list_quarantine().unwrap()[0].restored);
        let _ = fs::remove_file(&source);
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn firewall_block_unblocks_over_ipc() {
        let (vault, mut runtime) = runtime_with_learning();
        let record = block_outbound_ip(
            &mut runtime,
            "evt-fw",
            4242,
            "beacon.exe",
            r"C:\Users\Public\beacon.exe",
            "203.0.113.10",
            Utc::now(),
        )
        .unwrap();
        let rule = record.firewall_rule.clone().expect("rule");
        assert!(rule.starts_with("403-Block-4242"));
        assert!(runtime.engine.firewall().rules.contains_key(&rule));

        match handle_request(
            &mut runtime,
            IpcRequest::RemoveFirewallRule {
                action_id: record.action_id.clone(),
            },
        ) {
            IpcResponse::ContainmentRolledBack { action } => {
                assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
            }
            other => panic!("unexpected response {other:?}"),
        }
        assert!(!runtime.engine.firewall().rules.contains_key(&rule));
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn unknown_rollback_returns_structured_error() {
        let (vault, mut runtime) = runtime_with_learning();
        match handle_request(
            &mut runtime,
            IpcRequest::RollbackContainment {
                action_id: "missing".into(),
            },
        ) {
            IpcResponse::RollbackRejected { error } => {
                assert_eq!(error.code, "unknown_action");
                assert_eq!(error.action_id.as_deref(), Some("missing"));
            }
            other => panic!("unexpected response {other:?}"),
        }
        let _ = fs::remove_dir_all(vault);
    }

    /// In-memory duplex: reads consume `input`, writes append to `output`.
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Duplex {
        fn new(input: Vec<u8>) -> Self {
            Self {
                input: Cursor::new(input),
                output: Vec::new(),
            }
        }
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.output.flush()
        }
    }
}
