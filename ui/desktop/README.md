# 403 desktop (`403.exe`)

Tauri v2 console and tray app for Project 403. The React UI talks to `403Service` over `\\.\pipe\403Ipc`. Pure command, tray, and IPC logic lives in `crates/desktop-core` so Linux CI can run `cargo test` without WebKit2GTK.

## Layout

- `crates/desktop-core` — identifiers, mock transport, Windows named-pipe client (`cfg(windows)`), containment ledger + `action_id` rollback, tray state
- `src-tauri` — `403.exe` shell, `tauri.conf.json`, capabilities. Build the real binary with `--features tauri-runtime`
- React + TypeScript + Vite frontend in `src/`

## Linux verification

```bash
cd ui/desktop
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
npm install
npm run typecheck
npm test
npm run build
```

## Windows

```powershell
cd ui/desktop
npm install
npm run build
cargo build -p desktop-app --features tauri-runtime --release
```

## The look

The app shares the look of 403.kshot.tech. Each page calls `useScene` to say what the world behind it shows, and `src/world/world.js` (three.js) draws it: the shield while an AI is on guard, a program in ice while 403 holds it. It draws at most 30 times a second and stops while another window is in use. The pictures `src/assets/world-*.webp` stand in on a PC without a graphics card, with "reduce motion" on, or when the person turns the moving background off in Settings.

The UI page is offline: strict CSP, no CDNs, no remote fonts, no telemetry.

`src-tauri/src/chat.rs` runs the optional chat model for questions about an alert. It downloads one pinned file, only after the person asks for it, and checks its SHA-256. `403-ask.exe` (in `/ask`) then answers offline. An answer is only text and cannot change what 403 does.

Live `403.exe` talks to `\\.\pipe\403Ipc` and reconnects if `403Service` is still starting or recovers after an SCM restart. If the pipe is down, the console shows an explicit disconnected state instead of mock alerts. Pass `--mock` or set `FOUR03_DESKTOP_MOCK=1` for local UI preview. `--tray` starts minimized to the tray.
