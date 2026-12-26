//! Error types for reversible containment.

use std::fmt;
use std::io;

/// Failure returned by allowlist checks, controllers, the vault, or the engine.
#[derive(Debug)]
pub enum ContainmentError {
    ProtectedTarget { pid: Option<u32>, image: String },
    MissingField(&'static str),
    InvalidIp(String),
    InvalidRuleName(String),
    NotSuspended { pid: u32 },
    DirectTerminateDenied { pid: u32 },
    PathTraversal(String),
    DestinationExists(String),
    IntegrityMismatch { expected: String, actual: String },
    TamperedPayload,
    InvalidVaultKey(String),
    UnsafeRestoreTarget(String),
    UnknownActionId(String),
    AlreadyRolledBack(String),
    AlreadyRestored(String),
    Io(io::Error),
    Crypto(String),
    Platform(String),
}

impl fmt::Display for ContainmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProtectedTarget { pid, image } => {
                write!(
                    f,
                    "containment refused for protected OS target pid={pid:?} image={image}"
                )
            }
            Self::MissingField(field) => write!(f, "containment request missing {field}"),
            Self::InvalidIp(ip) => write!(f, "invalid remote IP {ip}"),
            Self::InvalidRuleName(name) => {
                write!(
                    f,
                    "firewall rule name {name} is outside the 403-Block prefix"
                )
            }
            Self::NotSuspended { pid } => {
                write!(f, "pid {pid} must be suspended before termination")
            }
            Self::DirectTerminateDenied { pid } => {
                write!(
                    f,
                    "direct termination of pid {pid} requires prior suspension or confirmed escalation"
                )
            }
            Self::PathTraversal(path) => write!(f, "refusing path traversal: {path}"),
            Self::DestinationExists(path) => {
                write!(f, "restore destination already exists: {path}")
            }
            Self::IntegrityMismatch { expected, actual } => {
                write!(
                    f,
                    "quarantine SHA-256 mismatch: expected {expected}, got {actual}"
                )
            }
            Self::TamperedPayload => {
                write!(f, "quarantine payload failed AES-256-GCM authentication")
            }
            Self::InvalidVaultKey(msg) => write!(f, "invalid quarantine vault key: {msg}"),
            Self::UnsafeRestoreTarget(path) => {
                write!(
                    f,
                    "refusing restore onto symlink or reparse-point target: {path}"
                )
            }
            Self::UnknownActionId(id) => write!(f, "unknown containment action id {id}"),
            Self::AlreadyRolledBack(id) => write!(f, "action {id} was already rolled back"),
            Self::AlreadyRestored(id) => write!(f, "vault object {id} was already restored"),
            Self::Io(err) => write!(f, "containment I/O error: {err}"),
            Self::Crypto(msg) => write!(f, "containment crypto error: {msg}"),
            Self::Platform(msg) => write!(f, "containment platform error: {msg}"),
        }
    }
}

impl std::error::Error for ContainmentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ContainmentError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub type Result<T> = std::result::Result<T, ContainmentError>;
