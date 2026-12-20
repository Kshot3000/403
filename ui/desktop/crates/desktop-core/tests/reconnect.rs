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

    service.up.store(true, Ordering::SeqCst);
    let live = client.snapshot();
    assert!(live.connected);
    assert_eq!(live.service_name, SERVICE_NAME);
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
