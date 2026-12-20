//! Tauri v2 window, tray, and invoke wiring for `403.exe`.

use desktop_core::{dispatch, DesktopClient, MockTransport, NamedPipeTransport, TrayState};
use serde_json::Value;
use std::sync::Mutex;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

enum Backend {
    Mock(DesktopClient<MockTransport>),
    #[cfg(windows)]
    Pipe(DesktopClient<NamedPipeTransport>),
}

impl Backend {
    fn connect() -> Self {
        #[cfg(windows)]
        {
            if let Ok(pipe) = NamedPipeTransport::connect() {
                return Self::Pipe(DesktopClient::new(pipe));
            }
        }
        Self::Mock(DesktopClient::new(MockTransport::new()))
    }

    fn dispatch(&mut self, command: &str, payload: Value) -> Result<Value, String> {
        match self {
            Self::Mock(client) => {
                dispatch(client, command, payload).map_err(|err| err.frontend_message())
            }
            #[cfg(windows)]
            Self::Pipe(client) => {
                dispatch(client, command, payload).map_err(|err| err.frontend_message())
            }
        }
    }

    fn tray_state(&mut self) -> TrayState {
        match self {
            Self::Mock(client) => client.snapshot().tray_state,
            #[cfg(windows)]
            Self::Pipe(client) => client.snapshot().tray_state,
        }
    }
}

struct AppState {
    backend: Mutex<Backend>,
}

#[tauri::command]
fn ui_command(
    state: tauri::State<AppState>,
    command: String,
    payload: Option<Value>,
) -> Result<Value, String> {
    let mut backend = state
        .backend
        .lock()
        .map_err(|_| "desktop state lock poisoned".to_string())?;
    backend.dispatch(
        &command,
        payload.unwrap_or(Value::Object(Default::default())),
    )
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--tray"]),
        ))
        .manage(AppState {
            backend: Mutex::new(Backend::connect()),
        })
        .invoke_handler(tauri::generate_handler![ui_command])
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "Open 403", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let tooltip = {
                let state = app.state::<AppState>();
                let mut backend = state.backend.lock().expect("desktop state");
                backend.tray_state().tooltip().to_string()
            };
            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip(&tooltip)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                if let Some(state) = window.try_state::<AppState>() {
                    if let Ok(mut backend) = state.backend.lock() {
                        let _ = backend.dispatch("minimize_to_tray", Value::Null);
                    }
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("failed to start 403 desktop");
}
