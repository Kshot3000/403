//! Read-only status exchange for an application-provided, trusted local transport.

use crate::{read_frame, write_frame, IpcRequest, IpcResponse, SERVICE_NAME};
use serde::Serialize;
use std::fmt;
use std::io::{self, Read, Write};

/// The baseline fields actually reported by the service. A snapshot does not
/// establish telemetry coverage, model selection, or protection status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceStatusSnapshot {
    pub learning_mode: bool,
    pub learning_remaining_secs: u64,
    pub alert_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusReadError {
    TransportUnavailable,
    InvalidReply,
    ServiceRejected,
}

impl fmt::Display for StatusReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TransportUnavailable => "403 service transport unavailable",
            Self::InvalidReply => "Invalid 403 service status response",
            Self::ServiceRejected => "403 service did not provide a status",
        })
    }
}

impl std::error::Error for StatusReadError {}

/// Send only GetStatus and decode the matching response. The caller must
/// authenticate the service endpoint and set an I/O deadline before calling.
/// A name in a JSON response is not authentication.
pub fn read_service_status(
    stream: &mut (impl Read + Write),
) -> Result<ServiceStatusSnapshot, StatusReadError> {
    write_frame(stream, &IpcRequest::GetStatus)
        .map_err(|_| StatusReadError::TransportUnavailable)?;
    let reply: IpcResponse = read_frame(stream).map_err(|err| match err.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => StatusReadError::InvalidReply,
        _ => StatusReadError::TransportUnavailable,
    })?;
    match reply {
        IpcResponse::Status {
            service_name,
            learning_mode,
            learning_remaining_secs,
            alert_count,
        } if service_name == SERVICE_NAME => Ok(ServiceStatusSnapshot {
            learning_mode,
            learning_remaining_secs,
            alert_count,
        }),
        IpcResponse::Error { .. } => Err(StatusReadError::ServiceRejected),
        _ => Err(StatusReadError::InvalidReply),
    }
}
