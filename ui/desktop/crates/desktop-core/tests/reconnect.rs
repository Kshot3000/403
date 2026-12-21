//! Reconnect and live-vs-mock guarantees for the 403 desktop IPC client.

use desktop_core::{
    DesktopBackend, DesktopClient, DesktopLaunchOptions, DesktopRequest, IpcTransport,
    MockTransport, ReconnectPolicy, ReconnectingTransport, TrayState, SERVICE_NAME,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Clone)]
struct ServiceSwitch {
    up: Arc<AtomicBool>,
}

impl ServiceSwitch {
    fn new(up: bool) -> Self {
        Self {
            up: Arc::new(AtomicBool::new(up)),
        }
    }

    fn connect(&self) -> desktop_core::Result<MockTransport> {
        if self.up.load(Ordering::SeqCst) {
            Ok(MockTransport::new())
        } else {
            Err(desktop_core::DesktopError::Disconnected)
        }
    }
}

#[test]
fn service_startup_race_shows_disconnected_then_live_snapshot() {
    let service = ServiceSwitch::new(false);
    let factory = service.clone();
    let mut client = DesktopClient::new(ReconnectingTransport::with_policy(
        move || factory.connect(),
        ReconnectPolicy::immediate(),
    ));

    let waiting = client.snapshot();
    assert!(!waiting.connected);
    assert_eq!(waiting.tray_state, TrayState::Disconnected);
    assert!(waiting.incidents.is_empty());
    assert!(waiting.review_health.is_none());

    service.up.store(true, Ordering::SeqCst);
    let live = client.snapshot();
    assert!(live.connected);
    assert_eq!(live.service_name, SERVICE_NAME);
    assert_eq!(
        live.review_health.unwrap().state,
        common::ipc::ReviewState::Off
    );
    assert!(!live.incidents.is_empty());
    assert_ne!(live.tray_state, TrayState::Disconnected);
}

#[test]
fn live_backend_never_falls_back_to_seeded_mock_alerts() {
    let mut live = DesktopBackend::live();
    let snapshot = live.snapshot();
    assert!(!live.is_mock());
    assert!(!snapshot.connected);
    assert!(snapshot.incidents.is_empty());
    assert_eq!(snapshot.tray_state, TrayState::Disconnected);

    let mut mock =
        DesktopBackend::from_options(&DesktopLaunchOptions::parse(["403.exe", "--mock"], None));
    let preview = mock.snapshot();
    assert!(mock.is_mock());
    assert!(preview.connected);
    assert!(!preview.incidents.is_empty());
}

#[test]
fn ping_after_reconnect_uses_live_service_name() {
    let service = ServiceSwitch::new(true);
    let factory = service.clone();
    let mut transport =
        ReconnectingTransport::with_policy(move || factory.connect(), ReconnectPolicy::immediate());
    let response = transport
        .roundtrip(&DesktopRequest::Ping)
        .expect("initial ping");
    match response {
        desktop_core::DesktopResponse::Pong { service_name } => {
            assert_eq!(service_name, SERVICE_NAME);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn optional_health_never_reuses_stale_data_or_replaces_service_status() {
    use desktop_core::{DesktopError, DesktopResponse};
    struct Probe(MockTransport, u8);
    impl IpcTransport for Probe {
        fn roundtrip(&mut self, request: &DesktopRequest) -> desktop_core::Result<DesktopResponse> {
            if matches!(request, DesktopRequest::GetScoringHealth) {
                match self.1 {
                    4 => return Err(DesktopError::Disconnected),
                    5 => {
                        self.0.service_mut().connected = false;
                        return Err(DesktopError::Disconnected);
                    }
                    1 => return Err(DesktopError::Unsupported("old service".into())),
                    2 => {
                        return Ok(DesktopResponse::ScoringHealth(
                            desktop_core::protocol::ScoringHealth {
                                backend: common::ipc::ScoringBackend::Onnx,
                                heuristic_reason: None,
                                evaluations: 1,
                                scoring_failures: 2,
                                last_score_failed: Some(true),
                            },
                        ))
                    }
                    3 => {
                        return Ok(DesktopResponse::Error {
                            message: "private-fixture-path".into(),
                        })
                    }
                    _ => {}
                }
            }
            self.0.roundtrip(request)
        }
    }
    let mut client = DesktopClient::new(Probe(MockTransport::new(), 0));
    assert!(client.snapshot().scoring_health.is_some());
    for mode in 1..=4 {
        client.transport_mut().1 = mode;
        let snapshot = client.snapshot();
        assert!(snapshot.connected);
        assert!(snapshot.scoring_health.is_none());
        assert!(!serde_json::to_string(&snapshot)
            .unwrap()
            .contains("private-fixture-path"));
    }
    client.transport_mut().1 = 0;
    assert!(client.snapshot().scoring_health.is_some());
    client.transport_mut().1 = 5;
    assert!(!client.snapshot().connected);
    assert!(client.snapshot().scoring_health.is_none());
}

#[test]
fn review_status_is_optional_on_legacy_services_and_preserves_live_counts() {
    use desktop_core::DesktopResponse;
    let mut wire = serde_json::json!({
        "op":"status", "service_name":SERVICE_NAME, "learning_mode":false,
        "learning_remaining_secs":0, "alert_count":3
    });
    let decode = |value| DesktopResponse::from_common(serde_json::from_value(value).unwrap());
    assert!(matches!(
        decode(wire.clone()),
        DesktopResponse::Status {
            review_health: None,
            ..
        }
    ));
    wire["review_health"] = serde_json::json!({"state":"reviewing","queued":2,"admission_drops":1});
    let DesktopResponse::Status {
        review_health: Some(health),
        ..
    } = decode(wire.clone())
    else {
        panic!("expected service review counts");
    };
    assert_eq!(health.state, common::ipc::ReviewState::Reviewing);
    assert_eq!((health.queued, health.admission_drops), (2, 1));
    assert!(health.outcomes.is_none());
    wire["review_health"]["outcomes"] = serde_json::json!({
        "published":3,"expired":2,"unavailable":1,"rejected":0,"backpressure":4
    });
    let mapped = serde_json::to_value(decode(wire.clone())).unwrap();
    assert_eq!(mapped["review_health"], wire["review_health"]);
}

#[test]
fn tray_reports_current_evidence_across_failure_recovery_and_disconnect() {
    use common::ipc::ScoringBackend;
    use desktop_core::protocol::ScoringHealth;
    let mut transport = MockTransport::new();
    transport.service_mut().incidents.clear();
    transport.service_mut().containment_actions.clear();
    let mut snapshot = DesktopClient::new(transport).snapshot();
    assert!(snapshot.connected);
    let health = |backend, evaluations, scoring_failures, last_score_failed| {
        Some(ScoringHealth {
            backend,
            heuristic_reason: None,
            evaluations,
            scoring_failures,
            last_score_failed,
        })
    };
    use ScoringBackend::{Heuristic, Onnx, Unknown};
    use TrayState::{AwaitingScore, ScoreFailed, ScoreSucceeded, ScoringUnavailable};
    for (sample, expected, wire) in [
        (None, ScoringUnavailable, "scoring_unavailable"),
        (
            health(Heuristic, 0, 0, None),
            AwaitingScore,
            "awaiting_score",
        ),
        (health(Onnx, 1, 1, Some(true)), ScoreFailed, "score_failed"),
        (
            health(Onnx, 2, 1, Some(false)),
            ScoreSucceeded,
            "score_succeeded",
        ),
        (
            health(Onnx, 1, 1, Some(false)),
            ScoringUnavailable,
            "scoring_unavailable",
        ),
        (
            health(Unknown, 1, 0, Some(false)),
            ScoringUnavailable,
            "scoring_unavailable",
        ),
        (
            health(Onnx, 1 << 53, 0, Some(false)),
            ScoringUnavailable,
            "scoring_unavailable",
        ),
        (
            health(Heuristic, 1, 0, Some(false)),
            ScoreSucceeded,
            "score_succeeded",
        ),
    ] {
        snapshot.scoring_health = sample;
        snapshot.refresh_tray();
        assert_eq!(snapshot.tray_state, expected);
        assert_eq!(serde_json::to_value(snapshot.tray_state).unwrap(), wire);
        assert_eq!(snapshot.protection_label, expected.protection_label());
        assert!(!snapshot.tray_state.tooltip().contains("Protected"));
    }
    snapshot.connected = false;
    snapshot.refresh_tray();
    assert_eq!(snapshot.tray_state, TrayState::Disconnected);
}

#[test]
fn active_containment_keeps_priority_over_failed_scoring() {
    let mut snapshot = DesktopClient::new(MockTransport::new()).snapshot();
    snapshot.scoring_health = Some(desktop_core::protocol::ScoringHealth {
        backend: common::ipc::ScoringBackend::Onnx,
        heuristic_reason: None,
        evaluations: 1,
        scoring_failures: 1,
        last_score_failed: Some(true),
    });
    snapshot.refresh_tray();
    assert_eq!(snapshot.tray_state, TrayState::ActionRequired);
    snapshot.containment_actions.clear();
    for row in &mut snapshot.incidents {
        row.suspended = false;
        row.firewall_rule = None;
        row.quarantine_id = None;
    }
    snapshot.refresh_tray();
    assert_eq!(snapshot.tray_state, TrayState::ScoreFailed);
    snapshot.scoring_health = None;
    snapshot.refresh_tray();
    assert_eq!(snapshot.tray_state, TrayState::TriageActive);
}
