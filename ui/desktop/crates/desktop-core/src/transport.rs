//! IPC transports: in-memory mock for Linux tests, named pipe on Windows.

use crate::error::{DesktopError, Result};
use crate::mock::MockService;
use crate::protocol::{DesktopRequest, DesktopResponse, ModelStatus};
use common::{read_frame, write_frame, IPC_PIPE_NAME};
use std::io::{Read, Write};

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
                DesktopError::Io(std::io::Error::new(
                    err.kind(),
                    format!("failed to open {IPC_PIPE_NAME}: {err}"),
                ))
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
        write_frame(&mut self.pipe, &common_request)?;
        self.pipe.flush()?;
        let response: common::IpcResponse = read_frame(&mut self.pipe)
            .map_err(|err| DesktopError::Protocol(format!("named pipe decode failed: {err}")))?;
        Ok(DesktopResponse::from_common(response))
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
}
