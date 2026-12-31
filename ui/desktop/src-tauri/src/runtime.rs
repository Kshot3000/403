//! Tauri v2 window, tray, and invoke wiring for `403.exe`.

use crate::chat::{Chat, ChatStatus, Question};
use crate::guard;
use desktop_core::{DesktopBackend, DesktopLaunchOptions, TrayState};
use investigator::{Ask, Worker};
use serde_json::Value;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent, WindowEvent};

const TRAY_ID: &str = "403-tray";
const TRAY_POLL: Duration = Duration::from_secs(2);

struct AppState {
    backend: Mutex<DesktopBackend>,
}

impl AppState {
    fn dispatch(&self, command: &str, payload: Value) -> Result<Value, String> {
        let mut backend = self
            .backend
            .lock()
            .map_err(|_| "desktop state lock poisoned".to_string())?;
        backend
            .dispatch(command, payload)
            .map_err(|err| err.frontend_message())
    }

    fn tray_state(&self) -> TrayState {
        let mut backend = self.backend.lock().expect("desktop state");
        backend.tray_state()
    }
}

fn sync_tray(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let tooltip = state.tray_state().tooltip().to_string();
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(&tooltip));
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
    if let Some(state) = app.try_state::<AppState>() {
        let _ = state.dispatch("restore_from_tray", Value::Null);
    }
    sync_tray(app);
}

#[tauri::command]
fn ui_command(
    app: AppHandle,
    state: tauri::State<AppState>,
    command: String,
    payload: Option<Value>,
) -> Result<Value, String> {
    let result = state.dispatch(
        &command,
        payload.unwrap_or(Value::Object(Default::default())),
    );
    sync_tray(&app);
    result
}

#[tauri::command]
fn chat_command(
    chat: tauri::State<Chat>,
    action: String,
    question: Option<Question>,
) -> Result<ChatStatus, String> {
    chat.dispatch(&action, question)
}

/// Not on the window's thread, because a model's provider can take a while.
#[tauri::command(async)]
fn guard_command(worker: tauri::State<Worker>, ask: Ask) -> Result<Value, String> {
    worker.answer(ask)
}

#[tauri::command(async)]
fn guard_test() -> Result<(), String> {
    guard::run_safe_test()
}

pub fn run() {
    let options = DesktopLaunchOptions::from_env();
    let mut backend = DesktopBackend::from_options(&options);
    backend.set_start_in_tray(options.start_in_tray);

    let chat = Chat::for_this_pc();
    let worker = guard::worker(&chat);

    tauri::Builder::default()
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--tray"]),
        ))
        .manage(AppState {
            backend: Mutex::new(backend),
        })
        .manage(chat)
        .manage(worker)
        .invoke_handler(tauri::generate_handler![
            ui_command,
            chat_command,
            guard_command,
            guard_test
        ])
        .setup(move |app| {
            let show = MenuItem::with_id(app, "show", "Open 403", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let tooltip = {
                let state = app.state::<AppState>();
                state.tray_state().tooltip().to_string()
            };
            let _tray = TrayIconBuilder::with_id(TRAY_ID)
                .menu(&menu)
                .tooltip(&tooltip)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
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
                        show_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            if options.start_in_tray {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }

            let handle = app.handle().clone();
            let worker = app.state::<Worker>().inner().clone();
            worker.start();
            thread::spawn(move || loop {
                thread::sleep(TRAY_POLL);
                sync_tray(&handle);
                // A stopped program needs the person, even with 403 in the tray.
                if worker.has_news() {
                    show_main_window(&handle);
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                if let Some(state) = window.try_state::<AppState>() {
                    let _ = state.dispatch("minimize_to_tray", Value::Null);
                }
                sync_tray(window.app_handle());
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to start 403 desktop")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                app.state::<Worker>().stop();
                app.state::<Chat>().stop_all();
            }
        });
}
