//! IPC transports: in-memory mock for Linux tests, named pipe on Windows.

use crate::error::{DesktopError, Result};
use crate::mock::MockService;
use crate::protocol::{DesktopRequest, DesktopResponse};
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
        write_frame(&mut self.pipe, request)?;
        self.pipe.flush()?;
        match read_frame::<_, DesktopResponse>(&mut self.pipe) {
            Ok(response) => Ok(response),
            Err(err) => {
                // `main` service replies with common::IpcResponse for the four
                // locked ops. Fall back so the UI can still show health/alerts.
                if request.as_common().is_some() {
                    return Err(DesktopError::Protocol(format!(
                        "named pipe decode failed: {err}"
                    )));
                }
                Err(DesktopError::Unsupported(
                    "403Service rejected a desktop rollback/model opcode".into(),
                ))
            }
        }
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
