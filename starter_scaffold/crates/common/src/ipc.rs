//! Length-prefixed JSON IPC framing and request/response messages.
//!
//! Frames are a little-endian `u32` payload length followed by a UTF-8 JSON
//! body. The same codec works over in-memory streams and Windows named pipes.

use crate::ContainmentAction;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};

/// Maximum accepted JSON payload size (1 MiB).
pub const IPC_MAX_FRAME_BYTES: u32 = 1_048_576;

/// One persisted guardrail / baseline alert returned over IPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: i64,
    pub event_id: String,
    pub timestamp_utc: String,
    pub rule_id: String,
    pub severity: String,
    pub pid: Option<u32>,
    pub image_name: Option<String>,
    pub summary: String,
    pub action_taken: ContainmentAction,
    pub learning_mode: bool,
    pub fast_path_override: bool,
}

/// Quarantine vault metadata row. File bytes live under [`crate::QUARANTINE_VAULT_DIR`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: i64,
    pub original_path: String,
    pub vault_path: String,
    pub sha256: String,
    pub quarantined_at_utc: String,
    pub restored: bool,
}

/// UI -> service request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetStatus,
    ListAlerts { limit: u32 },
    ListQuarantine,
}

/// Service -> UI response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        service_name: String,
    },
    Status {
        service_name: String,
        learning_mode: bool,
        learning_remaining_secs: u64,
        alert_count: u64,
    },
    Alerts {
        alerts: Vec<AlertRecord>,
    },
    Quarantine {
        entries: Vec<QuarantineRecord>,
    },
    Error {
        message: String,
    },
}

/// Writes one length-prefixed JSON frame.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(value).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC JSON encode failed: {err}"),
        )
    })?;
    if payload.len() > IPC_MAX_FRAME_BYTES as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "IPC frame length {} exceeds max {}",
                payload.len(),
                IPC_MAX_FRAME_BYTES
            ),
        ));
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads one length-prefixed JSON frame.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf);
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame length must be greater than zero",
        ));
    }
    if len > IPC_MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame length {len} exceeds max {IPC_MAX_FRAME_BYTES}"),
        ));
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC JSON decode failed: {err}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SERVICE_NAME;
    use std::io::Cursor;

    #[test]
    fn request_response_roundtrip_over_memory_stream() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &IpcRequest::Ping).unwrap();
        write_frame(
            &mut buf,
            &IpcResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            },
        )
        .unwrap();

        let mut cursor = Cursor::new(buf);
        let request: IpcRequest = read_frame(&mut cursor).unwrap();
        let response: IpcResponse = read_frame(&mut cursor).unwrap();
        assert_eq!(request, IpcRequest::Ping);
        assert_eq!(
            response,
            IpcResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            }
        );
    }

    #[test]
    fn list_alerts_request_roundtrip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &IpcRequest::ListAlerts { limit: 25 }).unwrap();
        let decoded: IpcRequest = read_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(decoded, IpcRequest::ListAlerts { limit: 25 });
    }

    #[test]
    fn rejects_zero_length_frame() {
        let mut cursor = Cursor::new(0u32.to_le_bytes().to_vec());
        let err = read_frame::<_, IpcRequest>(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_oversize_frame_header() {
        let mut cursor = Cursor::new((IPC_MAX_FRAME_BYTES + 1).to_le_bytes().to_vec());
        let err = read_frame::<_, IpcRequest>(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_truncated_payload() {
        let mut bytes = 8u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"short");
        let err = read_frame::<_, IpcRequest>(&mut Cursor::new(bytes)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
