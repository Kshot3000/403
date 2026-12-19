mod etw_collector;

use etw_collector::{start_etw_pipeline, ProcessTreeCache};
use std::sync::Arc;
use tokio::sync::mpsc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    tracing::info!("Local AI PC Security Service booting...");

    let tree = Arc::new(ProcessTreeCache::default());
    let (tx, mut rx) = mpsc::channel(4096);

    let collector_handle = tokio::spawn(async move {
        if let Err(e) = start_etw_pipeline(tree, tx).await {
            tracing::error!("ETW pipeline error: {e:?}");
        }
    });

    while let Some(event) = rx.recv().await {
        tracing::info!(
            event_id = %event.event_id,
            proc = %event.process.image_name,
            pid = event.process.pid,
            "Captured normalized telemetry event"
        );
        // Next steps for Agents 2 & 3:
        // 1. Extract 20-dim Tier1FeatureVector
        // 2. Score via ONNX Runtime (< 1ms)
        // 3. If score >= 0.65 -> dispatch to Tier 2 SLM + Containment Engine
    }

    collector_handle.await?;
    Ok(())
}
