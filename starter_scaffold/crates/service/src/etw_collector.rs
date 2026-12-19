//! ETW collector skeleton.
//!
//! Live `ferrisetw` / Win32 subscription belongs behind `#[cfg(windows)]` and
//! requires Administrator or SYSTEM on a Windows 10/11 test VM. This Linux
//! workspace compiles a local sample emitter so the rest of the pipeline can
//! be exercised without kernel telemetry.

use crate::process_tree::SharedProcessTreeGraph;
use chrono::Utc;
use common::{EventType, IntegrityLevel, ProcessInfo, TelemetryEvent};
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Core Windows ETW Provider GUIDs (subscription is Windows-only).
pub const GUID_KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
pub const GUID_KERNEL_FILE: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
pub const GUID_POWERSHELL: &str = "A0C1853B-5C40-4B15-8766-3CF1C58F985A";
pub const GUID_DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";

/// Placeholder entrypoint for starting the collector and streaming normalized events.
/// Agent 1 follow-up: replace the sample emitter with `ferrisetw` callbacks on Windows.
pub async fn start_etw_pipeline(
    tree: Arc<SharedProcessTreeGraph>,
    tx: mpsc::Sender<TelemetryEvent>,
) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        tracing::info!(
            "Windows target: live ETW session is not wired yet (providers: {}, {}, {}, {})",
            GUID_KERNEL_PROCESS,
            GUID_KERNEL_FILE,
            GUID_POWERSHELL,
            GUID_DNS_CLIENT
        );
        start_windows_etw_session()?;
    }

    #[cfg(not(windows))]
    {
        tracing::info!(
            "Non-Windows target: ETW/Win32 collectors disabled; emitting a local sample event"
        );
    }

    emit_sample_event(&tree, &tx).await
}

/// Windows-only ETW session hook. Real `ferrisetw` subscription lands in a later slice.
#[cfg(windows)]
fn start_windows_etw_session() -> anyhow::Result<()> {
    // Intentionally empty until ferrisetw is enabled for Windows builds.
    // Keep this function free of Linux-incompatible Win32 types.
    Ok(())
}

async fn emit_sample_event(
    tree: &SharedProcessTreeGraph,
    tx: &mpsc::Sender<TelemetryEvent>,
) -> anyhow::Result<()> {
    let now = Utc::now();
    tree.with_graph_mut(|graph| {
        graph.record_process_start(
            1024,
            4,
            "cmd.exe",
            r"C:\Windows\System32\cmd.exe",
            Some("cmd.exe".to_string()),
            now,
        );
        graph.record_process_start(
            4242,
            1024,
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some("powershell.exe -NoP -W Hidden -Enc SQBFAFgA...".to_string()),
            now,
        );
    });

    let (lineage, metrics) = tree.with_graph_mut(|graph| {
        (graph.lineage(4242), graph.metrics(4242, now))
    });

    let event = TelemetryEvent {
        event_id: Uuid::new_v4(),
        timestamp_utc: now,
        event_type: EventType::ProcessStart,
        process: ProcessInfo {
            pid: 4242,
            ppid: 1024,
            image_name: "powershell.exe".to_string(),
            image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
            command_line: Some("powershell.exe -NoP -W Hidden -Enc SQBFAFgA...".to_string()),
            sha256: None,
            is_signed: true,
            signer_name: Some("Microsoft Windows".to_string()),
            integrity_level: Some(IntegrityLevel::Medium),
            lineage,
        },
        metrics_window_60s: Some(metrics),
        network_detail: None,
        script_detail: None,
    };

    tx.send(event).await?;
    Ok(())
}
