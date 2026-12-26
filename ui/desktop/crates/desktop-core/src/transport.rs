//! IPC transports: in-memory mock for Linux tests, named pipe on Windows.

#[cfg(windows)]
use crate::error::is_disconnect_io;
use crate::error::{DesktopError, Result};
use crate::mock::MockService;
use crate::protocol::{DesktopRequest, DesktopResponse, ModelStatus};
use common::{read_frame, write_frame, IPC_PIPE_NAME};
use std::io::{Read, Write};
use std::time::Duration;

/// Request/response transport used by [`crate::client::DesktopClient`].
pub trait IpcTransport {
    fn roundtrip(&mut self, request: &DesktopRequest) -> Result<DesktopResponse>;
}

/// Cross-platform mock that never touches Windows APIs.
#[derive(Debug, Default)]
pub struct MockTransport {
    service: MockService,
}

impl MockTransport {
    pub fn new() -> Self {
        Self {
            service: MockService::seeded(),
        }
    }

    pub fn disconnected() -> Self {
        let mut transport = Self::new();
        transport.service.connected = false;
        transport
    }

    pub fn service(&self) -> &MockService {
        &self.service
    }

    pub fn service_mut(&mut self) -> &mut MockService {
        &mut self.service
    }
}

impl IpcTransport for MockTransport {
    fn roundtrip(&mut self, request: &DesktopRequest) -> Result<DesktopResponse> {
        if !self.service.connected {
            return Err(DesktopError::Disconnected);
        }
        Ok(self.service.handle(request.clone()))
    }
}

/// In-memory duplex that encodes frames with the locked `common` codec.
pub fn roundtrip_over_memory<T: IpcTransport>(
    transport: &mut T,
    request: &DesktopRequest,
) -> Result<DesktopResponse> {
    let mut outbound = Vec::new();
    write_frame(&mut outbound, request).map_err(DesktopError::from)?;
    let decoded: DesktopRequest =
        read_frame(&mut outbound.as_slice()).map_err(DesktopError::from)?;
    let response = transport.roundtrip(&decoded)?;
    let mut inbound = Vec::new();
    write_frame(&mut inbound, &response).map_err(DesktopError::from)?;
    read_frame(&mut inbound.as_slice()).map_err(DesktopError::from)
}

/// Local reply for desktop-only opcodes that live `403Service` does not speak.
pub fn desktop_only_response(request: &DesktopRequest) -> Result<DesktopResponse> {
    match request {
        DesktopRequest::GetModelStatus => Ok(DesktopResponse::ModelStatus {
            status: ModelStatus::offline_fallback(),
        }),
        DesktopRequest::ListIncidents { .. } => Err(DesktopError::Unsupported(
            "403Service does not implement list_incidents; desktop falls back to list_alerts"
                .into(),
        )),
        other => Err(DesktopError::Unsupported(format!(
            "403Service rejected a desktop-only opcode {other:?}"
        ))),
    }
}

/// Windows named-pipe client for `\\.\pipe\403Ipc`.
#[cfg(windows)]
#[derive(Debug)]
pub struct NamedPipeTransport {
    pipe: std::fs::File,
}

#[cfg(windows)]
impl NamedPipeTransport {
    pub fn connect() -> Result<Self> {
        use std::fs::OpenOptions;
        let pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(IPC_PIPE_NAME)
            .map_err(|err| {
                if is_disconnect_io(&err) {
                    DesktopError::Disconnected
                } else {
                    DesktopError::Io(std::io::Error::new(
                        err.kind(),
                        format!("failed to open {IPC_PIPE_NAME}: {err}"),
                    ))
                }
            })?;
        Ok(Self { pipe })
    }
}

#[cfg(windows)]
impl IpcTransport for NamedPipeTransport {
    fn roundtrip(&mut self, request: &DesktopRequest) -> Result<DesktopResponse> {
        let Some(common_request) = request.as_common() else {
            return desktop_only_response(request);
        };
        write_frame(&mut self.pipe, &common_request).map_err(map_pipe_io)?;
        self.pipe.flush().map_err(map_pipe_io)?;
        let response: common::IpcResponse = read_frame(&mut self.pipe).map_err(|err| {
            if is_disconnect_io(&err) {
                DesktopError::Disconnected
            } else {
                DesktopError::Protocol(format!("named pipe decode failed: {err}"))
            }
        })?;
        Ok(DesktopResponse::from_common(response))
    }
}

#[cfg(windows)]
fn map_pipe_io(err: std::io::Error) -> DesktopError {
    if is_disconnect_io(&err) {
        DesktopError::Disconnected
    } else {
        DesktopError::Io(err)
    }
}

/// Non-Windows stub so the type exists for documentation and compile checks.
#[cfg(not(windows))]
#[derive(Debug)]
pub struct NamedPipeTransport;

#[cfg(not(windows))]
impl NamedPipeTransport {
    pub fn connect() -> Result<Self> {
        let _ = IPC_PIPE_NAME;
        Err(DesktopError::Unsupported(
            "named pipe transport requires Windows 10/11".into(),
        ))
    }
}

#[cfg(not(windows))]
impl IpcTransport for NamedPipeTransport {
    fn roundtrip(&mut self, _request: &DesktopRequest) -> Result<DesktopResponse> {
        Err(DesktopError::Unsupported(
            "named pipe transport requires Windows 10/11".into(),
        ))
    }
}

/// Bounded reconnect policy so a UI command cannot hang on a down pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Connect attempts per command, including the first try.
    pub max_attempts: u32,
    /// Delay before the second attempt. Later attempts double this, capped.
    pub initial_backoff: Duration,
    /// Upper bound on a single backoff sleep.
    pub max_backoff: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(40),
            max_backoff: Duration::from_millis(160),
        }
    }
}

impl ReconnectPolicy {
    /// No sleeps. Used by unit tests that drive a fake service.
    pub fn immediate() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
        }
    }

    fn backoff_for_attempt(self, attempt: u32) -> Duration {
        if attempt == 0 || self.initial_backoff.is_zero() {
            return Duration::ZERO;
        }
        let shift = attempt.saturating_sub(1).min(8);
        let millis = self
            .initial_backoff
            .as_millis()
            .saturating_mul(1u128 << shift);
        let capped = millis.min(self.max_backoff.as_millis());
        Duration::from_millis(capped as u64)
    }
}

/// Lazily opens an IPC session and reconnects after broken-pipe / disconnect.
///
/// Each command tries a bounded number of connects. Failure returns
/// [`DesktopError::Disconnected`] instead of substituting mock alerts.
pub struct ReconnectingTransport<T, F>
where
    T: IpcTransport,
    F: FnMut() -> Result<T>,
{
    connect: F,
    session: Option<T>,
    policy: ReconnectPolicy,
    last_error: Option<String>,
}

impl<T, F> ReconnectingTransport<T, F>
where
    T: IpcTransport,
    F: FnMut() -> Result<T>,
{
    /// Lazy transport: the first command opens the pipe.
    pub fn new(connect: F) -> Self {
        Self::with_policy(connect, ReconnectPolicy::default())
    }

    pub fn with_policy(connect: F, policy: ReconnectPolicy) -> Self {
        Self {
            connect,
            session: None,
            policy,
            last_error: None,
        }
    }

    /// True after a successful connect that has not since dropped.
    pub fn is_connected(&self) -> bool {
        self.session.is_some()
    }

    /// Last connect or disconnect message, if any.
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    fn drop_session(&mut self, reason: impl Into<String>) {
        self.session = None;
        self.last_error = Some(reason.into());
    }

    fn ensure_session(&mut self) -> Result<()> {
        if self.session.is_some() {
            return Ok(());
        }
        let attempts = self.policy.max_attempts.max(1);
        let mut last = DesktopError::Disconnected;
        for attempt in 0..attempts {
            let delay = self.policy.backoff_for_attempt(attempt);
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            match (self.connect)() {
                Ok(session) => {
                    self.session = Some(session);
                    self.last_error = None;
                    return Ok(());
                }
                Err(err) => {
                    last = if err.is_disconnect() {
                        DesktopError::Disconnected
                    } else {
                        err
                    };
                    self.last_error = Some(last.to_string());
                }
            }
        }
        Err(if last.is_disconnect() {
            DesktopError::Disconnected
        } else {
            last
        })
    }
}

impl<T, F> IpcTransport for ReconnectingTransport<T, F>
where
    T: IpcTransport,
    F: FnMut() -> Result<T>,
{
    fn roundtrip(&mut self, request: &DesktopRequest) -> Result<DesktopResponse> {
        self.ensure_session()?;
        let first = self
            .session
            .as_mut()
            .expect("session established")
            .roundtrip(request);
        // The service could have committed a rollback before the reply was lost.
        // Discard the session even for a malformed frame and never resend the command.
        if let (Err(_), Some((action_id, _))) = (&first, request.rollback_target()) {
            self.drop_session("Rollback result unconfirmed");
            return Err(DesktopError::rollback_unconfirmed(action_id));
        }
        match first {
            Ok(response) => Ok(response),
            Err(err) if err.is_disconnect() => {
                self.drop_session(err.to_string());
                self.ensure_session()?;
                match self
                    .session
                    .as_mut()
                    .expect("session re-established")
                    .roundtrip(request)
                {
                    Ok(response) => Ok(response),
                    Err(retry_err) if retry_err.is_disconnect() => {
                        self.drop_session(retry_err.to_string());
                        Err(DesktopError::Disconnected)
                    }
                    Err(retry_err) => Err(retry_err),
                }
            }
            Err(err) => Err(err),
        }
    }
}

/// Live reconnecting client for `\\.\pipe\403Ipc`.
pub type LivePipeTransport =
    ReconnectingTransport<NamedPipeTransport, fn() -> Result<NamedPipeTransport>>;

/// Construct the live named-pipe transport used by `403.exe`.
pub fn live_pipe_transport() -> LivePipeTransport {
    ReconnectingTransport::new(NamedPipeTransport::connect)
}

/// Byte-stream helper used by tests that want explicit Read/Write framing.
pub fn exchange_frames<S: Read + Write>(
    stream: &mut S,
    request: &DesktopRequest,
) -> Result<DesktopResponse> {
    write_frame(stream, request)?;
    Ok(read_frame(stream)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::{read_frame, write_frame, IpcRequest, IpcResponse, SERVICE_NAME};
    use std::io::Cursor;

    struct ScriptedService {
        replies: Vec<IpcResponse>,
    }

    impl IpcTransport for ScriptedService {
        fn roundtrip(&mut self, request: &DesktopRequest) -> Result<DesktopResponse> {
            let Some(common_request) = request.as_common() else {
                return desktop_only_response(request);
            };
            let mut outbound = Vec::new();
            write_frame(&mut outbound, &common_request).unwrap();
            let decoded: IpcRequest = read_frame(&mut outbound.as_slice()).unwrap();
            assert_eq!(decoded, common_request);
            let reply = self.replies.remove(0);
            Ok(DesktopResponse::from_common(reply))
        }
    }

    #[test]
    fn named_pipe_codec_roundtrip_uses_common_contract() {
        let mut service = ScriptedService {
            replies: vec![IpcResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            }],
        };
        let response = service.roundtrip(&DesktopRequest::Ping).unwrap();
        assert_eq!(
            response,
            DesktopResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            }
        );
    }

    #[test]
    fn desktop_only_model_status_does_not_require_service_opcode() {
        let response = desktop_only_response(&DesktopRequest::GetModelStatus).unwrap();
        match response {
            DesktopResponse::ModelStatus { status } => {
                assert!(status.offline);
                assert!(!status.cloud_calls);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn mock_memory_roundtrip_lists_containment_ledger() {
        let mut transport = MockTransport::new();
        let response = roundtrip_over_memory(
            &mut transport,
            &DesktopRequest::ListContainmentActions { limit: 10 },
        )
        .unwrap();
        match response {
            DesktopResponse::ContainmentActions { actions } => {
                assert!(actions
                    .iter()
                    .any(|action| action.action_id == "act-suspend-4242"));
                assert!(actions
                    .iter()
                    .any(|action| action.firewall_rule.as_deref() == Some("403-Block-5100")));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn exchange_frames_preserves_resume_action_id() {
        let mut outbound = Vec::new();
        write_frame(
            &mut outbound,
            &DesktopRequest::ResumeProcess {
                action_id: "act-suspend-4242".into(),
            },
        )
        .unwrap();
        let decoded: IpcRequest = read_frame(&mut Cursor::new(outbound)).unwrap();
        assert_eq!(
            decoded,
            IpcRequest::ResumeProcess {
                action_id: "act-suspend-4242".into(),
            }
        );
    }

    use crate::client::DesktopClient;
    use crate::tray::TrayState;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    #[derive(Clone)]
    struct FakePipeControl {
        up: Arc<AtomicBool>,
        drop_next: Arc<AtomicBool>,
    }

    impl FakePipeControl {
        fn new(up: bool) -> Self {
            Self {
                up: Arc::new(AtomicBool::new(up)),
                drop_next: Arc::new(AtomicBool::new(false)),
            }
        }

        fn connect(&self) -> Result<FakeSession> {
            if self.up.load(Ordering::SeqCst) {
                Ok(FakeSession {
                    drop_next: self.drop_next.clone(),
                    inner: MockTransport::new(),
                })
            } else {
                Err(DesktopError::Disconnected)
            }
        }
    }

    struct FakeSession {
        drop_next: Arc<AtomicBool>,
        inner: MockTransport,
    }

    impl IpcTransport for FakeSession {
        fn roundtrip(&mut self, request: &DesktopRequest) -> Result<DesktopResponse> {
            if self.drop_next.swap(false, Ordering::SeqCst) {
                return Err(DesktopError::Io(std::io::Error::from(
                    std::io::ErrorKind::BrokenPipe,
                )));
            }
            self.inner.roundtrip(request)
        }
    }

    fn reconnecting_client(
        control: FakePipeControl,
    ) -> DesktopClient<ReconnectingTransport<FakeSession, impl FnMut() -> Result<FakeSession>>>
    {
        DesktopClient::new(ReconnectingTransport::with_policy(
            move || control.connect(),
            ReconnectPolicy::immediate(),
        ))
    }

    #[test]
    fn initial_connect_failure_is_disconnected_then_reconnects_when_service_returns() {
        let control = FakePipeControl::new(false);
        let mut client = reconnecting_client(control.clone());

        let down = client.snapshot();
        assert!(!down.connected);
        assert_eq!(down.tray_state, TrayState::Disconnected);
        assert_eq!(down.protection_label, "Not connected");
        assert!(down.incidents.is_empty());
        assert!(down.quarantine.is_empty());
        assert!(down.containment_actions.is_empty());
        assert!(!client.transport().is_connected());

        control.up.store(true, Ordering::SeqCst);
        let up = client.snapshot();
        assert!(up.connected);
        assert_ne!(up.tray_state, TrayState::Disconnected);
        assert!(!up.incidents.is_empty());
        assert!(client.transport().is_connected());
        assert_eq!(client.ping().unwrap(), SERVICE_NAME);
    }

    #[test]
    fn mid_session_pipe_drop_reconnects_on_next_command() {
        let control = FakePipeControl::new(true);
        let mut client = reconnecting_client(control.clone());
        assert_eq!(client.ping().unwrap(), SERVICE_NAME);
        assert!(client.transport().is_connected());

        control.drop_next.store(true, Ordering::SeqCst);
        let snapshot = client.snapshot();
        assert!(snapshot.connected);
        assert!(!snapshot.incidents.is_empty());
        assert!(client.transport().is_connected());
    }

    #[test]
    fn mid_session_drop_while_service_stays_down_returns_disconnected() {
        let control = FakePipeControl::new(true);
        let mut client = reconnecting_client(control.clone());
        assert!(client.snapshot().connected);

        control.drop_next.store(true, Ordering::SeqCst);
        control.up.store(false, Ordering::SeqCst);
        let snapshot = client.snapshot();
        assert!(!snapshot.connected);
        assert_eq!(snapshot.tray_state, TrayState::Disconnected);
        assert!(snapshot.incidents.is_empty());
        assert!(!client.transport().is_connected());
    }

    #[test]
    fn reconnect_attempts_are_bounded_and_do_not_hang() {
        let started = Instant::now();
        let mut transport = ReconnectingTransport::with_policy(
            || Err::<MockTransport, _>(DesktopError::Disconnected),
            ReconnectPolicy::default(),
        );
        let err = transport.roundtrip(&DesktopRequest::Ping).unwrap_err();
        assert!(matches!(err, DesktopError::Disconnected));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "reconnect hung for {:?}",
            started.elapsed()
        );
        assert!(!transport.is_connected());
    }

    #[test]
    fn live_named_pipe_without_service_does_not_invent_mock_alerts() {
        let mut client = DesktopClient::new(live_pipe_transport());
        let snapshot = client.snapshot();
        assert!(!snapshot.connected);
        assert_eq!(snapshot.tray_state, TrayState::Disconnected);
        assert!(snapshot.incidents.is_empty());
        assert!(snapshot.containment_actions.is_empty());
        assert_eq!(snapshot.pipe_name, r"\\.\pipe\403Ipc");
    }

    #[test]
    fn explicit_mock_transport_still_serves_preview_alerts() {
        let mut client = DesktopClient::new(MockTransport::new());
        let snapshot = client.snapshot();
        assert!(snapshot.connected);
        assert!(!snapshot.incidents.is_empty());
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::*;
    use crate::client::DesktopClient;
    use common::{ContainmentAction, ContainmentLedgerStatus};
    use std::cell::Cell;

    struct LostReply<'a>(&'a Cell<usize>);

    impl IpcTransport for LostReply<'_> {
        fn roundtrip(&mut self, request: &DesktopRequest) -> Result<DesktopResponse> {
            if matches!(request, DesktopRequest::Ping) {
                return Ok(DesktopResponse::Pong {
                    service_name: common::SERVICE_NAME.into(),
                });
            }
            self.0.set(self.0.get() + 1);
            Err(DesktopError::Disconnected)
        }
    }

    #[test]
    fn lost_rollback_reply_never_replays_but_next_read_reconnects() {
        let calls = Cell::new(0);
        let mut transport = ReconnectingTransport::with_policy(
            || Ok(LostReply(&calls)),
            ReconnectPolicy::immediate(),
        );
        for request in [
            DesktopRequest::RollbackContainment {
                action_id: "a".into(),
            },
            DesktopRequest::ResumeProcess {
                action_id: "a".into(),
            },
            DesktopRequest::RemoveFirewallRule {
                action_id: "a".into(),
            },
            DesktopRequest::RestoreQuarantine {
                action_id: "a".into(),
            },
        ] {
            calls.set(0);
            let err = transport.roundtrip(&request).unwrap_err();
            assert_eq!(calls.get(), 1);
            assert!(
                matches!(err, DesktopError::Rollback(e) if e.code == "outcome_unknown" && e.action_id.as_deref() == Some("a"))
            );
            assert!(!transport.is_connected());
            transport.roundtrip(&DesktopRequest::Ping).unwrap();
            assert!(transport.is_connected());
        }
    }

    struct Fixed(DesktopResponse);
    impl IpcTransport for Fixed {
        fn roundtrip(&mut self, _: &DesktopRequest) -> Result<DesktopResponse> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn resume_requires_matching_successful_ledger_record() {
        let id = "act-suspend-4242";
        let request = DesktopRequest::ResumeProcess {
            action_id: id.into(),
        };
        let mut mock = MockTransport::default();
        let response = mock.roundtrip(&request).unwrap();
        let DesktopResponse::ContainmentRolledBack { action } = response else {
            panic!("missing mock receipt")
        };
        let check = |action| {
            DesktopClient::new(Fixed(DesktopResponse::ContainmentRolledBack { action }))
                .request(request.clone())
        };
        check(action.clone()).unwrap();
        let mut wrong_id = action.clone();
        wrong_id.action_id = "private-other".into();
        let mut wrong_kind = action.clone();
        wrong_kind.action_kind = ContainmentAction::BlockOutboundIp;
        let mut active = action.clone();
        active.status = ContainmentLedgerStatus::Active;
        let mut failed = action;
        failed.rollback_error = Some("private-error".into());
        for invalid in [wrong_id, wrong_kind, active, failed] {
            let err = check(invalid).unwrap_err();
            assert!(!err.frontend_message().contains("private"));
            assert!(matches!(err, DesktopError::Rollback(e) if e.code == "outcome_unknown"));
        }
    }
}
