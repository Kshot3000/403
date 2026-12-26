//! Pure UI command dispatch. Tauri invoke handlers call into this module.

use crate::client::DesktopClient;
use crate::error::{DesktopError, Result};
use crate::snapshot::DesktopSnapshot;
use crate::transport::IpcTransport;
use crate::tray::WindowMode;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertTreeArg {
    alert_id: i64,
    event_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssessmentVisibility {
    hidden: bool,
}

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
        "get_alert_tree" => {
            use crate::protocol::{DesktopRequest, DesktopResponse};
            let AlertTreeArg { alert_id, event_id } = parse(payload)?;
            let response = client.request(DesktopRequest::GetAlertTree { alert_id, event_id })?;
            let DesktopResponse::AlertTree { tree } = response else {
                return Err(DesktopError::Protocol(
                    "unexpected process tree reply".into(),
                ));
            };
            serde_json::to_value(tree).map_err(|err| DesktopError::Protocol(err.to_string()))
        }
        "get_snapshot" => snapshot_value(client),
        "set_assessments_hidden" => {
            let args: AssessmentVisibility = parse(payload)?;
            client.set_assessments_hidden(args.hidden);
            snapshot_value(client)
        }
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

#[cfg(test)]
mod tree_tests {
    use super::*;
    use crate::transport::MockTransport;

    #[test]
    fn tree_command_requires_matching_alert_and_does_not_accept_a_pid() {
        let mut client = DesktopClient::new(MockTransport::new());
        let event = "550e8400-e29b-41d4-a716-446655440001";
        let args = json!({"alert_id":1,"event_id":event});
        let result = dispatch(&mut client, "get_alert_tree", args).unwrap();
        assert_eq!(result["nodes"][0]["image_name"], "locker.exe");
        assert!(dispatch(
            &mut client,
            "get_alert_tree",
            json!({"alert_id":2,"event_id":event})
        )
        .unwrap()
        .is_null());
        assert!(dispatch(
            &mut client,
            "get_alert_tree",
            json!({"alert_id":1,"event_id":event,"pid":123})
        )
        .is_err());
    }
}

#[cfg(test)]
mod visibility_tests {
    use super::*;
    use crate::transport::MockTransport;

    #[test]
    fn privacy_survives_tray_reconnect_and_rollback_without_changing_evidence() {
        let mut client = DesktopClient::new(MockTransport::new());
        client.transport_mut().service_mut().incidents[0]
            .alert
            .advisory = Some(common::ipc::AlertAdvisory {
            verdict: common::VerdictLevel::Suspicious,
            summary: "nested fixture".into(),
        });
        let original = client.snapshot();
        let hidden = dispatch(
            &mut client,
            "set_assessments_hidden",
            json!({"hidden":true}),
        )
        .unwrap();
        assert_eq!(hidden["assessments_hidden"], true);
        assert_eq!(
            hidden["incidents"][0]["alert"]["summary"],
            original.incidents[0].alert.summary
        );
        assert_eq!(
            hidden["containment_actions"],
            json!(original.containment_actions)
        );
        assert_eq!(hidden["tray_state"], json!(original.tray_state));
        assert!(!hidden.to_string().contains("nested fixture"));
        for command in ["minimize_to_tray", "restore_from_tray", "get_snapshot"] {
            let value = dispatch(&mut client, command, Value::Null).unwrap();
            assert!(value["incidents"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["tier2_summary"].is_null()
                    && row["tier2_verdict"].is_null()
                    && row["alert"]["advisory"].is_null()));
        }
        client.transport_mut().service_mut().connected = false;
        let disconnected = client.snapshot();
        assert!(!disconnected.connected && disconnected.assessments_hidden);
        client.transport_mut().service_mut().connected = true;
        let rollback = dispatch(
            &mut client,
            "resume_process",
            json!({"action_id":"act-suspend-4242"}),
        )
        .unwrap();
        assert_eq!(rollback["snapshot"]["assessments_hidden"], true);
        assert!(rollback["snapshot"]["incidents"][0]["tier2_summary"].is_null());
        let shown = dispatch(
            &mut client,
            "set_assessments_hidden",
            json!({"hidden":false}),
        )
        .unwrap();
        assert_eq!(
            shown["incidents"][0]["tier2_summary"],
            json!(original.incidents[0].tier2_summary)
        );
        assert_eq!(
            shown["incidents"][0]["alert"]["advisory"]["summary"],
            "nested fixture"
        );
    }

    #[test]
    fn visibility_accepts_only_a_boolean_and_is_local_to_one_client() {
        let mut client = DesktopClient::new(MockTransport::new());
        dispatch(
            &mut client,
            "set_assessments_hidden",
            json!({"hidden":true}),
        )
        .unwrap();
        for payload in [
            json!({}),
            json!({"hidden":"false"}),
            json!({"hidden":false,"action_id":"x"}),
        ] {
            assert!(dispatch(&mut client, "set_assessments_hidden", payload).is_err());
        }
        assert!(client.snapshot().assessments_hidden);
        assert!(
            !DesktopClient::new(MockTransport::new())
                .snapshot()
                .assessments_hidden
        );
    }
}
