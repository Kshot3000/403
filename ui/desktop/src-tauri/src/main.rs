//! `403.exe` entry point. The Tauri runtime is feature-gated so Linux CI can
//! compile this crate without WebKit2GTK.

fn main() {
    #[cfg(feature = "tauri-runtime")]
    {
        desktop_app::runtime::run();
    }
    #[cfg(not(feature = "tauri-runtime"))]
    {
        eprintln!(
            "403.exe requires --features tauri-runtime (Tauri v2 + WebView2 on Windows 10/11)."
        );
        std::process::exit(2);
    }
}
