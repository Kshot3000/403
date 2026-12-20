//! Pure UI command dispatch. Tauri invoke handlers call into this module.

use crate::client::DesktopClient;
use crate::error::{DesktopError, Result};
use crate::snapshot::DesktopSnapshot;
use crate::transport::IpcTransport;
use crate::tray::WindowMode;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct ActionIdArg {
    action_id: String,
}

#[derive(Debug, Deserialize)]
struct LimitArg {
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    50
}

/// Dispatch a frontend command against a live client.
pub fn dispatch<T: IpcTransport>(
    client: &mut DesktopClient<T>,
    command: &str,
    payload: Value,
) -> Result<Value> {
    match command {
        "get_snapshot" => snapshot_value(client),
        "list_containment_actions" => {
            let args: LimitArg = parse(payload)?;
            let actions = client.list_containment_actions(args.limit)?;
            serde_json::to_value(actions).map_err(|err| DesktopError::Protocol(err.to_string()))
        }
        "rollback_containment" => {
            let args: ActionIdArg = parse(payload)?;
            let action = client.rollback_containment(&args.action_id)?;
            rollback_value(client, action)
        }
        "resume_process" => {
            let args: ActionIdArg = parse(payload)?;
            let action = client.resume_process(&args.action_id)?;
            rollback_value(client, action)
        }
        "remove_firewall_rule" => {
            let args: ActionIdArg = parse(payload)?;
            let action = client.remove_firewall_rule(&args.action_id)?;
            rollback_value(client, action)
        }
        "restore_quarantine" => {
            let args: ActionIdArg = parse(payload)?;
            let action = client.restore_quarantine(&args.action_id)?;
            rollback_value(client, action)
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

fn rollback_value<T: IpcTransport>(
    client: &mut DesktopClient<T>,
    action: common::ContainmentLedgerRecord,
) -> Result<Value> {
    Ok(json!({
        "detail": format!("rolled back {}", action.action_id),
        "action": action,
        "snapshot": client.snapshot(),
    }))
}

fn snapshot_value<T: IpcTransport>(client: &mut DesktopClient<T>) -> Result<Value> {
    let snapshot: DesktopSnapshot = client.snapshot();
    serde_json::to_value(snapshot).map_err(|err| DesktopError::Protocol(err.to_string()))
}

fn parse<T: for<'de> Deserialize<'de>>(payload: Value) -> Result<T> {
    serde_json::from_value(payload).map_err(|err| DesktopError::Rejected(err.to_string()))
}
