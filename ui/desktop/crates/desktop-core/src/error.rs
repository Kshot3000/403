//! Desktop client errors. Messages stay free of host secrets.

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
    Disconnected,
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Protocol(msg) => write!(f, "IPC protocol error: {msg}"),
            Self::Service(msg) => write!(f, "service error: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported operation: {msg}"),
            Self::Rejected(msg) => write!(f, "command rejected: {msg}"),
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
