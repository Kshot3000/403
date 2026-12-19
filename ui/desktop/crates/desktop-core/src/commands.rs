//! Pure UI command dispatch. Tauri invoke handlers call into this module.

use crate::client::DesktopClient;
use crate::error::{DesktopError, Result};
use crate::snapshot::DesktopSnapshot;
use crate::transport::IpcTransport;
use crate::tray::WindowMode;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct PidArg {
    pid: u32,
}

#[derive(Debug, Deserialize)]
struct IdArg {
    id: i64,
}

/// Dispatch a frontend command against a live client.
pub fn dispatch<T: IpcTransport>(
    client: &mut DesktopClient<T>,
    command: &str,
    payload: Value,
) -> Result<Value> {
    match command {
        "get_snapshot" => {
            let snapshot = client.snapshot();
            serde_json::to_value(snapshot).map_err(|err| DesktopError::Protocol(err.to_string()))
        }
        "resume_process" => {
            let args: PidArg = parse(payload)?;
            let detail = client.resume_process(args.pid)?;
            Ok(json!({ "detail": detail, "snapshot": client.snapshot() }))
        }
        "remove_firewall_rule" => {
            let args: PidArg = parse(payload)?;
            let detail = client.remove_firewall_rule(args.pid)?;
            Ok(json!({ "detail": detail, "snapshot": client.snapshot() }))
        }
        "restore_quarantine" => {
            let args: IdArg = parse(payload)?;
            let detail = client.restore_quarantine(args.id)?;
            Ok(json!({ "detail": detail, "snapshot": client.snapshot() }))
        }
        "minimize_to_tray" => {
            client.set_window_mode(WindowMode::HiddenToTray);
            snapshot_value(client)
        }
        "restore_from_tray" => {
            client.set_window_mode(WindowMode::Visible);
            snapshot_value(client)
        }
        other => Err(DesktopError::Rejected(format!("unknown command {other}"))),
    }
}

fn snapshot_value<T: IpcTransport>(client: &mut DesktopClient<T>) -> Result<Value> {
    let snapshot: DesktopSnapshot = client.snapshot();
    serde_json::to_value(snapshot).map_err(|err| DesktopError::Protocol(err.to_string()))
}

fn parse<T: for<'de> Deserialize<'de>>(payload: Value) -> Result<T> {
    serde_json::from_value(payload).map_err(|err| DesktopError::Rejected(err.to_string()))
}
