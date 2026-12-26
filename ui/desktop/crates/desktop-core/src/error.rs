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
    pub(crate) fn rollback_unconfirmed(action_id: &str) -> Self {
        Self::Rollback(IpcRollbackError {
            action_id: Some(action_id.to_owned()),
            code: "outcome_unknown".into(),
            message: "Check the containment ledger before trying again.".into(),
        })
    }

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

    /// True when the IPC session is gone and a reconnect should be attempted.
    pub fn is_disconnect(&self) -> bool {
        match self {
            Self::Disconnected => true,
            Self::Io(err) => is_disconnect_io(err),
            Self::Protocol(message) => {
                let lower = message.to_ascii_lowercase();
                lower.contains("named pipe")
                    || lower.contains("broken pipe")
                    || lower.contains("unexpected eof")
            }
            Self::Unsupported(message) => {
                // Linux CI stub: named pipes are unavailable, which is a live-mode
                // disconnect rather than a cue to invent mock alerts.
                message.contains("named pipe transport requires Windows")
            }
            _ => false,
        }
    }
}

/// Classify I/O failures that mean `\\.\pipe\403Ipc` dropped or never opened.
pub fn is_disconnect_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NotFound
            | io::ErrorKind::TimedOut
            | io::ErrorKind::AddrNotAvailable
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_classifier_covers_pipe_drop_kinds() {
        assert!(DesktopError::Disconnected.is_disconnect());
        assert!(DesktopError::Io(io::Error::from(io::ErrorKind::BrokenPipe)).is_disconnect());
        assert!(DesktopError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)).is_disconnect());
        assert!(DesktopError::Protocol("named pipe decode failed: eof".into()).is_disconnect());
        assert!(!DesktopError::Service("learning mode".into()).is_disconnect());
        assert!(!DesktopError::Rejected("unknown command".into()).is_disconnect());
    }
}
