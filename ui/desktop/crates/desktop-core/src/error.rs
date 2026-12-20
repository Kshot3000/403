//! Desktop client errors. Messages stay free of host secrets.

use common::IpcRollbackError;
use serde_json::json;
use std::fmt;
use std::io;

/// Failure talking to `403Service` or applying a local UI command.
#[derive(Debug)]
pub enum DesktopError {
    Io(io::Error),
    Protocol(String),
    Service(String),
    Unsupported(String),
    Rejected(String),
    Rollback(IpcRollbackError),
    Disconnected,
}

impl DesktopError {
    /// Frontend-facing payload. Rollback failures stay structured JSON so the
    /// React console can render `IpcRollbackError` banners without parsing prose.
    pub fn frontend_message(&self) -> String {
        match self {
            Self::Rollback(error) => json!({
                "op": "rollback_rejected",
                "error": error,
            })
            .to_string(),
            other => other.to_string(),
        }
    }
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Protocol(msg) => write!(f, "IPC protocol error: {msg}"),
            Self::Service(msg) => write!(f, "service error: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported operation: {msg}"),
            Self::Rejected(msg) => write!(f, "command rejected: {msg}"),
            Self::Rollback(error) => {
                write!(f, "rollback rejected [{}]: {}", error.code, error.message)
            }
            Self::Disconnected => write!(f, "403Service is not connected"),
        }
    }
}

impl std::error::Error for DesktopError {}

impl From<io::Error> for DesktopError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub type Result<T> = std::result::Result<T, DesktopError>;
