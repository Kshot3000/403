use chrono::Utc;
use common::{BASELINE_DB_PATH, SERVICE_NAME};
use service::{
    ingest_event, start_etw_pipeline, start_ipc_server, BaselineStore, SharedBaselineStore,
    SharedProcessTreeGraph,
};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if let Some(arg) = args.next() {
        anyhow::ensure!(
            arg == "--self-test" && args.next().is_none(),
            "Usage: 403d [--self-test]"
        );
        service::etw_collector::self_test().await?;
        println!("Synthetic self-test passed: 4 lifecycle events, in-memory baseline, no live monitoring.");
        return Ok(());
    }
    service::etw_collector::require_live_collector()?;
    tracing_subscriber::fmt::init();
    tracing::info!(service = SERVICE_NAME, "{SERVICE_NAME} booting...");

    let db_path = baseline_db_path();
    let store = BaselineStore::open(&db_path)?;
    store.verify_wal_mode()?;
    store.ensure_learning_mode_started(Utc::now())?;
    store.prune_expired_baseline(Utc::now())?;
    tracing::info!(
        path = %store.path().display(),
        journal_mode = %store.journal_mode()?,
        learning_mode = store.is_learning_mode(Utc::now())?,
        "Opened 7-day behavioral baseline"
    );
    let store: SharedBaselineStore = Arc::new(Mutex::new(store));

    let ipc_store = Arc::clone(&store);
    tokio::spawn(async move {
        if let Err(err) = start_ipc_server(ipc_store).await {
            tracing::error!("IPC server error: {err:?}");
        }
    });

    let tree = Arc::new(SharedProcessTreeGraph::new());
    let (tx, mut rx) = mpsc::channel(4096);

    let collector_handle = tokio::spawn({
        let tree = Arc::clone(&tree);
        async move { start_etw_pipeline(tree, tx).await }
    });

    while let Some(event) = rx.recv().await {
        let now = Utc::now();
        let (parent_image_name, mutation_count_3s, avg_entropy_3s) = tree.with_graph_mut(|graph| {
            graph.guardrail_context(event.process.pid, event.process.ppid, event.timestamp_utc)
        });

        let decision = {
            let guard = store
                .lock()
                .map_err(|_| anyhow::anyhow!("baseline store lock poisoned"))?;
            ingest_event(
                &guard,
                &event,
                parent_image_name,
                mutation_count_3s,
                avg_entropy_3s,
                false,
                now,
            )?
        };

        tracing::info!(
            event_id = %event.event_id,
            proc = %event.process.image_name,
            pid = event.process.pid,
            hits = decision.hits.len(),
            action = ?decision.action,
            fast_path = decision.fast_path_override,
            "Captured normalized telemetry event"
        );
        // Next steps for Workstream 2:
        // 1. Extract 20-dim Tier1FeatureVector
        // 2. Score via ONNX Runtime (< 1ms)
        // 3. If score >= 0.65 -> dispatch to Tier 2 SLM + Containment Engine
    }

    collector_handle.await??;
    Ok(())
}

fn baseline_db_path() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        std::path::PathBuf::from(BASELINE_DB_PATH)
    }
    #[cfg(not(windows))]
    {
        let _ = BASELINE_DB_PATH;
        std::env::temp_dir().join("403-baseline.sqlite")
    }
}
