//! Service-side IPC request handling and Windows Named Pipe transport.
//!
//! Framing is length-prefixed JSON from `common::ipc`. Live `\\.\pipe\403Ipc`
//! serving is `#[cfg(windows)]`-gated and requires a Windows 10/11 VM.

use crate::baseline::BaselineStore;
use crate::guard;
use crate::runtime::{receipt_from_record, ServiceRuntime, SharedRuntime};
use anyhow::{Context, Result};
use chrono::Utc;
use common::guard::{CaseRecord, GuardRejection, GuardStatus};
use common::{
    read_frame, write_frame, ContainmentAction, ContainmentLedgerRecord, ContainmentLedgerStatus,
    IpcRequest, IpcResponse, IpcRollbackError, IPC_PIPE_NAME, SERVICE_NAME,
};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

/// Shared store handle used by older call sites that only need baseline reads.
pub type SharedBaselineStore = Arc<Mutex<BaselineStore>>;

/// Protected DACL for `\\.\pipe\403Ipc`.
///
/// SYSTEM and Administrators get full control. Interactive users get read/write
/// so `403.exe` can request 1-click rollback. The descriptor is protected so
/// the default Everyone/anonymous ACLs are never applied.
pub const IPC_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

/// Dispatches one request against the service runtime.
pub fn handle_request(runtime: &mut ServiceRuntime, request: IpcRequest) -> IpcResponse {
    match request {
        IpcRequest::Ping => IpcResponse::Pong {
            service_name: SERVICE_NAME.to_string(),
        },
        IpcRequest::GetAlertTree { alert_id, event_id } => IpcResponse::AlertTree {
            tree: runtime.lineages.current_tree(alert_id, &event_id),
        },
        IpcRequest::GetScoringHealth => {
            use common::ipc::{HeuristicReason, ScoringBackend};
            use inference::Tier1BackendStatus;
            let health = &runtime.scoring_health;
            let (backend, heuristic_reason) = match runtime.scorer.backend_status() {
                Tier1BackendStatus::OnnxLoaded => (ScoringBackend::Onnx, None),
                Tier1BackendStatus::HeuristicOnly => (
                    ScoringBackend::Heuristic,
                    Some(HeuristicReason::HeuristicOnly),
                ),
                Tier1BackendStatus::FallbackModelMissing => (
                    ScoringBackend::Heuristic,
                    Some(HeuristicReason::ModelMissing),
                ),
                Tier1BackendStatus::FallbackModelUnavailable => (
                    ScoringBackend::Heuristic,
                    Some(HeuristicReason::ModelUnavailable),
                ),
            };
            IpcResponse::ScoringHealth {
                backend,
                heuristic_reason,
                evaluations: health.evaluations,
                scoring_failures: health.scoring_failures,
                last_score_failed: health.last_score_failed,
            }
        }
        IpcRequest::GetStatus => match status_response(runtime) {
            Ok(response) => response,
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::ListAlerts { limit } => match runtime.store.list_alerts(limit.max(1)) {
            Ok(mut alerts) => {
                runtime.triage.attach_reviews(&mut alerts);
                runtime.lineages.attach(&mut alerts);
                IpcResponse::Alerts { alerts }
            }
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
        IpcRequest::GetGuard => guard_status(guard::status(runtime, Utc::now())),
        IpcRequest::SetGuard { settings } => {
            guard_status(guard::set_settings(runtime, settings, Utc::now()))
        }
        IpcRequest::ForgetRule { rule_id } => {
            guard_status(guard::forget_rule(runtime, rule_id, Utc::now()))
        }
        IpcRequest::GetCase { case_id } => guard_case(guard::get(runtime, case_id)),
        IpcRequest::ClaimCase { investigator, take } => {
            match guard::claim(runtime, investigator, take, Utc::now()) {
                Ok(claim) => IpcResponse::CaseClaimed { claim },
                Err(error) => IpcResponse::GuardRejected { error },
            }
        }
        IpcRequest::SubmitVerdict {
            case_id,
            claim,
            verdict,
        } => guard_case(guard::submit(runtime, case_id, &claim, verdict, Utc::now())),
        IpcRequest::FailCase {
            case_id,
            claim,
            failure,
        } => guard_case(guard::fail(runtime, case_id, &claim, failure, Utc::now())),
        IpcRequest::DecideCase { case_id, decision } => {
            guard_case(guard::decide(runtime, case_id, decision, Utc::now()))
        }
        // Reads files, so `respond` answers it without the runtime's lock.
        IpcRequest::CaseEvidence { .. } => IpcResponse::Error {
            message: "evidence needs a shared runtime".to_string(),
        },
    }
}

fn guard_status(answer: Result<GuardStatus, GuardRejection>) -> IpcResponse {
    match answer {
        Ok(status) => IpcResponse::Guard { status },
        Err(error) => IpcResponse::GuardRejected { error },
    }
}

fn guard_case(answer: Result<CaseRecord, GuardRejection>) -> IpcResponse {
    match answer {
        Ok(case) => IpcResponse::Case { case },
        Err(error) => IpcResponse::GuardRejected { error },
    }
}

/// Who is on the other end of the pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// The installed desktop app, or a program that runs as administrator.
    Trusted,
    /// Any other program of a signed-in person.
    Other,
}

/// Any program on the PC can open the pipe. Without this check, malware that
/// 403 froze could have a second program undo the freeze or answer for the AI.
fn needs_trust(request: &IpcRequest) -> bool {
    match request {
        IpcRequest::Ping
        | IpcRequest::GetStatus
        | IpcRequest::GetScoringHealth
        | IpcRequest::GetAlertTree { .. }
        | IpcRequest::ListAlerts { .. }
        | IpcRequest::ListQuarantine
        | IpcRequest::ListContainmentActions { .. } => false,
        IpcRequest::RollbackContainment { .. }
        | IpcRequest::ResumeProcess { .. }
        | IpcRequest::RemoveFirewallRule { .. }
        | IpcRequest::RestoreQuarantine { .. }
        // Cases hold the full commands of programs.
        | IpcRequest::GetGuard
        | IpcRequest::GetCase { .. }
        | IpcRequest::SetGuard { .. }
        | IpcRequest::ClaimCase { .. }
        | IpcRequest::CaseEvidence { .. }
        | IpcRequest::SubmitVerdict { .. }
        | IpcRequest::FailCase { .. }
        | IpcRequest::DecideCase { .. }
        | IpcRequest::ForgetRule { .. } => true,
    }
}

/// Answers one request from a client.
pub fn respond(runtime: &SharedRuntime, request: IpcRequest, caller: Caller) -> IpcResponse {
    if caller == Caller::Other && needs_trust(&request) {
        tracing::warn!("Refused a request that only the 403 app may make");
        return IpcResponse::Error {
            message: "only the installed 403 app or an administrator can do this".to_string(),
        };
    }
    if let IpcRequest::CaseEvidence {
        case_id,
        claim,
        kind,
    } = request
    {
        return match guard::evidence(runtime, case_id, &claim, kind, Utc::now()) {
            Ok(facts) => IpcResponse::Evidence { facts },
            Err(error) => IpcResponse::GuardRejected { error },
        };
    }
    match runtime.lock() {
        Ok(mut runtime) => handle_request(&mut runtime, request),
        Err(_) => IpcResponse::Error {
            message: "service runtime lock poisoned".to_string(),
        },
    }
}

/// Undoes one action for the service itself, whatever its kind.
pub(crate) fn undo(
    runtime: &mut ServiceRuntime,
    action_id: &str,
) -> std::result::Result<ContainmentLedgerRecord, IpcRollbackError> {
    rollback_action_inner(runtime, action_id, None)
}

fn status_response(runtime: &ServiceRuntime) -> Result<IpcResponse> {
    let store = &runtime.store;
    let now = Utc::now();
    Ok(IpcResponse::Status {
        service_name: SERVICE_NAME.to_string(),
        learning_mode: store.is_learning_mode(now)?,
        learning_remaining_secs: store.learning_remaining_secs(now)?,
        alert_count: store.alert_count()?,
        review_health: Some(runtime.triage.health()),
    })
}

fn rollback_action(
    runtime: &mut ServiceRuntime,
    action_id: &str,
    expected: Option<ContainmentAction>,
) -> IpcResponse {
    match rollback_action_inner(runtime, action_id, expected) {
        Ok(action) => {
            guard::person_undid(runtime, action_id, Utc::now());
            IpcResponse::ContainmentRolledBack { action }
        }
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
                runtime
                    .store
                    .mark_quarantine_restored(&vault_path)
                    .map_err(|err| {
                        rollback_error(Some(action_id), "store_error", err.to_string())
                    })?;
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
        let response = respond(runtime, request, Caller::Trusted);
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

/// Serves IPC until [`crate::scm::ShutdownWaiter`] fires.
///
/// [`start_ipc_server`] keeps its original signature. Linux builds wait for
/// shutdown so the service loop can drain the named-pipe task with the same
/// signal used by SCM stop and console Ctrl+C.
pub async fn start_ipc_server_with_shutdown(
    runtime: SharedRuntime,
    shutdown: crate::scm::ShutdownWaiter,
) -> Result<()> {
    #[cfg(windows)]
    {
        windows_pipe::serve_with_shutdown(runtime, shutdown).await
    }
    #[cfg(not(windows))]
    {
        let _ = runtime;
        tracing::info!(
            pipe = IPC_PIPE_NAME,
            "Named pipe transport is Windows-only; IPC framing remains available for local tests"
        );
        let mut shutdown = shutdown;
        shutdown.wait().await;
        Ok(())
    }
}

#[cfg(windows)]
mod windows_pipe {
    use super::*;
    use anyhow::bail;
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    pub async fn serve(runtime: SharedRuntime) -> Result<()> {
        tracing::info!(
            pipe = IPC_PIPE_NAME,
            sddl = IPC_PIPE_SDDL,
            "Starting 403 Named Pipe server"
        );
        let security = PipeSecurity::from_sddl(IPC_PIPE_SDDL)?;
        loop {
            let server = create_pipe(&security)?;
            accept_client(server, &runtime).await?;
        }
    }

    pub async fn serve_with_shutdown(
        runtime: SharedRuntime,
        mut shutdown: crate::scm::ShutdownWaiter,
    ) -> Result<()> {
        tracing::info!(
            pipe = IPC_PIPE_NAME,
            sddl = IPC_PIPE_SDDL,
            "Starting 403 Named Pipe server"
        );
        let security = PipeSecurity::from_sddl(IPC_PIPE_SDDL)?;
        loop {
            let server = create_pipe(&security)?;
            tokio::select! {
                _ = shutdown.wait() => {
                    tracing::info!(pipe = IPC_PIPE_NAME, "Stopping 403 Named Pipe server");
                    return Ok(());
                }
                accepted = accept_client(server, &runtime) => {
                    accepted?;
                }
            }
        }
    }

    async fn accept_client(
        server: tokio::net::windows::named_pipe::NamedPipeServer,
        runtime: &SharedRuntime,
    ) -> Result<()> {
        server
            .connect()
            .await
            .context("named pipe client connect failed")?;
        let runtime = Arc::clone(runtime);
        tokio::spawn(async move {
            if let Err(err) = serve_connected(server, runtime).await {
                tracing::warn!("IPC client session ended: {err:?}");
            }
        });
        Ok(())
    }

    fn create_pipe(security: &PipeSecurity) -> Result<NamedPipeServer> {
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(false)
            .reject_remote_clients(true);
        unsafe {
            options
                .create_with_security_attributes_raw(IPC_PIPE_NAME, security.attrs_ptr())
                .with_context(|| format!("failed to create named pipe {IPC_PIPE_NAME}"))
        }
    }

    struct PipeSecurity {
        descriptor: PSECURITY_DESCRIPTOR,
        attrs: SECURITY_ATTRIBUTES,
    }

    impl PipeSecurity {
        fn from_sddl(sddl: &str) -> Result<Self> {
            let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || descriptor.is_null() {
                bail!("failed to convert 403Ipc SDDL");
            }
            Ok(Self {
                descriptor,
                attrs: SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: descriptor,
                    bInheritHandle: 0,
                },
            })
        }

        fn attrs_ptr(&self) -> *mut c_void {
            &self.attrs as *const SECURITY_ATTRIBUTES as *mut c_void
        }
    }

    // The descriptor is uniquely owned and only freed on drop.
    unsafe impl Send for PipeSecurity {}

    impl Drop for PipeSecurity {
        fn drop(&mut self) {
            if !self.descriptor.is_null() {
                unsafe {
                    LocalFree(self.descriptor as HLOCAL);
                }
                self.descriptor = std::ptr::null_mut();
            }
        }
    }

    /// The client stays connected while this runs, so its process id is its own.
    fn caller_of(pipe: &NamedPipeServer) -> Caller {
        // A build from source has its two programs in different folders.
        if cfg!(debug_assertions) {
            return Caller::Trusted;
        }
        let mut pid = 0;
        if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
            return Caller::Other;
        }
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Caller::Other;
        }
        let trusted = is_desktop_app(process) || is_elevated(process);
        unsafe { CloseHandle(process) };
        if trusted {
            Caller::Trusted
        } else {
            Caller::Other
        }
    }

    /// Only administrators can put a program in the folder of this service.
    fn is_desktop_app(process: HANDLE) -> bool {
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        let ok =
            unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length) };
        let Ok(expected) = std::env::current_exe() else {
            return false;
        };
        let expected = expected.with_file_name(common::UI_BINARY);
        let found = String::from_utf16_lossy(&buffer[..(length as usize).min(buffer.len())]);
        ok != 0 && found.eq_ignore_ascii_case(&expected.to_string_lossy())
    }

    fn is_elevated(process: HANDLE) -> bool {
        let mut token = std::ptr::null_mut();
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut size,
            )
        };
        unsafe { CloseHandle(token) };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    async fn serve_connected(
        mut pipe: tokio::net::windows::named_pipe::NamedPipeServer,
        runtime: SharedRuntime,
    ) -> Result<()> {
        let caller = caller_of(&pipe);
        loop {
            let request: IpcRequest = match read_frame_async(&mut pipe).await {
                Ok(request) => request,
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(err) => return Err(err).context("failed to read named pipe request"),
            };
            let response = respond(&runtime, request, caller);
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
    #[cfg(not(windows))]
    use crate::pipeline::{block_outbound_ip, process_event, quarantine_file, PipelineObservation};
    use crate::runtime::ServiceRuntime;
    #[cfg(not(windows))]
    use chrono::TimeZone;
    use common::{ContainmentAction, IpcRequest, IpcResponse};
    #[cfg(not(windows))]
    use common::{EventType, IntegrityLevel, ProcessInfo, TelemetryEvent};
    #[cfg(not(windows))]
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

    #[cfg(not(windows))]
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
    #[ignore = "requires approved local ORT_DYLIB_PATH and synthetic TIER1_ONNX_PATH"]
    fn loaded_classifier_omits_heuristic_reason_before_first_score() {
        let (vault, mut runtime) = runtime_with_learning();
        let path = std::env::var_os("TIER1_ONNX_PATH").expect("synthetic classifier");
        runtime.scorer = inference::Tier1Scorer::from_classifier_path(path).unwrap();
        let response = handle_request(&mut runtime, IpcRequest::GetScoringHealth);
        assert_eq!(
            serde_json::to_value(response).unwrap(),
            serde_json::json!({"op":"scoring_health","backend":"onnx",
                "evaluations":0,"scoring_failures":0,"last_score_failed":null})
        );
        drop(runtime);
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn scoring_health_wire_is_read_only_and_runtime_local() {
        let (vault, mut runtime) = runtime_with_learning();
        let query = |runtime: &mut ServiceRuntime| {
            let mut request = Vec::new();
            write_frame(&mut request, &IpcRequest::GetScoringHealth).unwrap();
            assert_eq!(&request[4..], br#"{"op":"get_scoring_health"}"#);
            let mut duplex = Duplex::new(request);
            serve_one(&mut duplex, runtime).unwrap();
            read_frame::<_, serde_json::Value>(&mut Cursor::new(duplex.output)).unwrap()
        };
        let initial = serde_json::json!({"op":"scoring_health","backend":"heuristic",
            "heuristic_reason":"heuristic_only",
            "evaluations":0,"scoring_failures":0,"last_score_failed":null});
        assert_eq!(query(&mut runtime), initial);
        runtime.scoring_health.record(true);
        let failed = serde_json::json!({"op":"scoring_health","backend":"heuristic",
            "heuristic_reason":"heuristic_only",
            "evaluations":1,"scoring_failures":1,"last_score_failed":true});
        assert_eq!(query(&mut runtime), failed);
        assert_eq!(query(&mut runtime), failed);
        assert_eq!(runtime.store.alert_count().unwrap(), 0);
        let (other_vault, mut other) = runtime_with_learning();
        assert_eq!(query(&mut other), initial);

        // Compare the entire response so neither the path nor loader errors can leak.
        let path = other_vault.join("private-fixture.onnx");
        let mut expected = initial.clone();
        for reason in ["model_missing", "model_unavailable"] {
            if reason == "model_unavailable" {
                fs::write(&path, b"ordinary text").unwrap();
            }
            other.scorer = inference::Tier1Scorer::load_from_candidates([path.clone()]);
            expected["heuristic_reason"] = serde_json::json!(reason);
            assert_eq!(query(&mut other), expected);
            other.scoring_health.record(false);
            expected["evaluations"] = serde_json::json!(other.scoring_health.evaluations);
            expected["last_score_failed"] = serde_json::json!(false);
            assert_eq!(query(&mut other), expected);
        }
        let _ = fs::remove_dir_all(vault);
        let _ = fs::remove_dir_all(other_vault);
    }

    #[cfg(not(windows))]
    #[test]
    fn scoring_health_counts_active_and_historical_scores_but_skips_bookkeeping() {
        let (vault, mut runtime) = runtime_with_learning();
        runtime.scoring_health.record(true);
        let mut event = sample_event(4242, "fixture.exe", r"C:\Synthetic\fixture.exe");
        let observation = PipelineObservation {
            parent_image_name: None,
            mutation_count_3s: 0,
            avg_entropy_3s: 0.0,
            opened_lsass_handle: false,
            now: event.timestamp_utc,
        };
        for kind in [EventType::ProcessStop, EventType::NetworkDisconnect] {
            event.event_type = kind;
            process_event(&mut runtime, &event, observation.clone()).unwrap();
        }
        assert_eq!(runtime.scoring_health.last_score_failed, Some(true));
        event.event_type = EventType::FileWriteBurst;
        process_event(&mut runtime, &event, observation.clone()).unwrap();
        crate::pipeline::process_historical_event(&mut runtime, &event, observation).unwrap();
        assert_eq!(
            handle_request(&mut runtime, IpcRequest::GetScoringHealth),
            IpcResponse::ScoringHealth {
                backend: common::ipc::ScoringBackend::Heuristic,
                heuristic_reason: Some(common::ipc::HeuristicReason::HeuristicOnly),
                evaluations: 3,
                scoring_failures: 1,
                last_score_failed: Some(false)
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
                review_health,
            } => {
                assert_eq!(review_health.unwrap().state, common::ipc::ReviewState::Off);
                assert_eq!(service_name, SERVICE_NAME);
                assert!(learning_mode);
                assert!(learning_remaining_secs > 0);
                assert_eq!(alert_count, 0);
            }
            other => panic!("unexpected response {other:?}"),
        }
        let _ = fs::remove_dir_all(vault);
    }

    #[cfg(not(windows))]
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

        // The same burst must not freeze the program the owner just released.
        let burst = |runtime: &mut ServiceRuntime| {
            process_event(
                runtime,
                &event,
                PipelineObservation {
                    parent_image_name: None,
                    mutation_count_3s: 80,
                    avg_entropy_3s: 7.9,
                    opened_lsass_handle: false,
                    now: event.timestamp_utc,
                },
            )
            .unwrap()
        };
        let again = burst(&mut runtime);
        assert!(again.containment.is_none());
        assert!(!again.decision.fast_path_override);
        assert!(!runtime.engine.process().is_suspended(4242));

        // A new run of the program is judged from scratch.
        runtime.engine.process_mut().insert(MockProcess {
            pid: 4242,
            parent_pid: 1000,
            image_name: "locker.exe".into(),
            image_path: r"C:\Users\Public\locker.exe".into(),
        });
        assert!(burst(&mut runtime).containment.is_some());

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

    #[cfg(not(windows))]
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

    #[cfg(not(windows))]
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
    fn pipe_sddl_locks_system_admin_and_interactive_user() {
        assert_eq!(IPC_PIPE_SDDL, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
        assert!(IPC_PIPE_SDDL.contains(";;;SY"));
        assert!(IPC_PIPE_SDDL.contains(";;;BA"));
        assert!(IPC_PIPE_SDDL.contains(";;;IU"));
        assert!(!IPC_PIPE_SDDL.contains(";;;WD"));
        assert!(!IPC_PIPE_SDDL.contains(";;;AN"));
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

    #[cfg(not(windows))]
    #[test]
    fn tree_request_is_read_only_and_pinned_to_the_alert_lifetime() {
        let (vault, mut runtime) = runtime_with_learning();
        let tree = Arc::new(crate::SharedProcessTreeGraph::new());
        runtime.lineages.bind(&tree);
        let event = sample_event(42, "fixture.exe", r"C:\Users\Public\fixture.exe");
        let at = event.timestamp_utc;
        tree.with_graph_mut(|g| {
            g.record_process_start(42, 1000, "fixture.exe", &event.process.image_path, None, at);
        });
        let result = process_event(
            &mut runtime,
            &event,
            PipelineObservation {
                parent_image_name: None,
                mutation_count_3s: 0,
                avg_entropy_3s: 0.0,
                opened_lsass_handle: false,
                now: at,
            },
        )
        .unwrap();
        let id = result.alert_ids[0];
        let query = |rt: &mut ServiceRuntime, event_id: Uuid| {
            let mut request = Vec::new();
            write_frame(
                &mut request,
                &IpcRequest::GetAlertTree {
                    alert_id: id,
                    event_id: event_id.to_string(),
                },
            )
            .unwrap();
            let mut duplex = Duplex::new(request);
            serve_one(&mut duplex, rt).unwrap();
            let payload = std::str::from_utf8(&duplex.output[4..]).unwrap();
            assert!(!payload.contains("private") && !payload.contains("pid"));
            let IpcResponse::AlertTree { tree } =
                read_frame(&mut Cursor::new(duplex.output)).unwrap()
            else {
                panic!("unexpected reply")
            };
            tree
        };
        assert!(query(&mut runtime, Uuid::new_v4()).is_none());
        assert_eq!(query(&mut runtime, event.event_id).unwrap().nodes.len(), 1);
        tree.with_graph_mut(|g| {
            assert!(query(&mut runtime, event.event_id).is_none());
            for (pid, parent, name) in [
                (43, 42, "a.exe"),
                (44, 42, "b.exe"),
                (45, 43, "leaf.exe"),
                (46, 42, "stopped.exe"),
            ] {
                g.record_process_start(
                    pid,
                    parent,
                    name,
                    r"C:\private\tool.exe",
                    Some("private args".into()),
                    at,
                );
            }
            g.record_process_stop(46, at);
        });
        let snapshot = query(&mut runtime, event.event_id).unwrap();
        assert!(!snapshot.partial);
        assert_eq!(
            snapshot
                .nodes
                .iter()
                .map(|n| (n.image_name.as_str(), n.parent))
                .collect::<Vec<_>>(),
            [
                ("fixture.exe", None),
                ("a.exe", Some(0)),
                ("b.exe", Some(0)),
                ("leaf.exe", Some(1))
            ]
        );
        tree.with_graph_mut(|g| g.record_process_stop(42, at));
        assert!(query(&mut runtime, event.event_id).is_none());
        tree.with_graph_mut(|g| {
            g.record_process_start(
                42,
                1000,
                "fixture.exe",
                &event.process.image_path,
                None,
                at + chrono::Duration::seconds(1),
            )
        });
        assert!(query(&mut runtime, event.event_id).is_none());
        assert!(runtime
            .store
            .list_containment_actions(10)
            .unwrap()
            .is_empty());
        let _ = fs::remove_dir_all(vault);
    }
}
