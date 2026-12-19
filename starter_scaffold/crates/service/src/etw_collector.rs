//! Starter ETW Collector Skeleton (Windows)
//! Agent 1 Task: Wire ferrisetw providers into this Tokio channel pipeline.
//! Requires elevated (Administrator / SYSTEM) privileges to start a kernel ETW session.

use common::{EventType, IntegrityLevel, ProcessInfo, TelemetryEvent, WindowMetrics60s};
use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Core Windows ETW Provider GUIDs
pub const GUID_KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
pub const GUID_KERNEL_FILE: &str    = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
pub const GUID_POWERSHELL: &str     = "A0C1853B-5C40-4B15-8766-3CF1C58F985A";
pub const GUID_DNS_CLIENT: &str     = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";

#[derive(Debug, Clone)]
pub struct ActiveProcessNode {
    pub pid: u32,
    pub ppid: u32,
    pub image_name: String,
    pub image_path: String,
    pub command_line: String,
    pub metrics: WindowMetrics60s,
}

/// Thread-safe in-memory process tree for resolving parent-child lineage in O(depth).
#[derive(Default)]
pub struct ProcessTreeCache {
    nodes: RwLock<HashMap<u32, ActiveProcessNode>>,
}

impl ProcessTreeCache {
    pub fn upsert(&self, node: ActiveProcessNode) {
        if let Ok(mut map) = self.nodes.write() {
            map.insert(node.pid, node);
        }
    }

    pub fn remove(&self, pid: u32) {
        if let Ok(mut map) = self.nodes.write() {
            map.remove(&pid);
        }
    }

    /// Walks ppid pointers up to 12 levels to reconstruct e.g. ["explorer.exe", "chrome.exe", "powershell.exe"]
    pub fn build_lineage(&self, start_pid: u32) -> Vec<String> {
        let mut chain = Vec::new();
        let Ok(map) = self.nodes.read() else { return chain; };

        let mut current = start_pid;
        for _ in 0..12 {
            if let Some(node) = map.get(&current) {
                chain.push(node.image_name.clone());
                if node.ppid == 0 || node.ppid == current {
                    break;
                }
                current = node.ppid;
            } else {
                break;
            }
        }
        chain.reverse();
        chain
    }
}

/// Computes Shannon entropy of a command-line or file buffer (0.0 .. 8.0)
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f32;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / len;
            -p * p.log2()
        })
        .sum()
}

/// Placeholder entrypoint for starting the ETW session and streaming normalized events.
/// Agent 1: Replace the simulated loop with `ferrisetw::trace::UserTrace::new()` callbacks.
pub async fn start_etw_pipeline(
    tree: Arc<ProcessTreeCache>,
    tx: mpsc::Sender<TelemetryEvent>,
) -> anyhow::Result<()> {
    tracing::info!("Starting ETW collector pipeline (GUIDs: Process, File, PowerShell, DNS)");

    // Example normalized event emission showing the exact contract
    let sample_node = ActiveProcessNode {
        pid: 4242,
        ppid: 1024,
        image_name: "powershell.exe".to_string(),
        image_path: "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string(),
        command_line: "powershell.exe -NoP -W Hidden -Enc SQBFAFgA...".to_string(),
        metrics: WindowMetrics60s::default(),
    };
    tree.upsert(sample_node.clone());

    let event = TelemetryEvent {
        event_id: Uuid::new_v4(),
        timestamp_utc: Utc::now(),
        event_type: EventType::ProcessStart,
        process: ProcessInfo {
            pid: sample_node.pid,
            ppid: sample_node.ppid,
            image_name: sample_node.image_name,
            image_path: sample_node.image_path,
            command_line: sample_node.command_line,
            sha256: None,
            is_signed: true,
            signer_name: Some("Microsoft Windows".to_string()),
            integrity_level: IntegrityLevel::Medium,
            lineage: tree.build_lineage(4242),
        },
        metrics_window_60s: sample_node.metrics,
        network_detail: None,
    };

    tx.send(event).await?;
    Ok(())
}
