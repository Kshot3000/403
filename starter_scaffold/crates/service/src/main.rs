use chrono::Utc;
use common::{BASELINE_DB_PATH, SERVICE_NAME};
use service::{
    process_event, start_etw_pipeline, start_ipc_server, PipelineObservation, ServiceRuntime,
    SharedProcessTreeGraph, SharedRuntime,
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
    let vault_root = service::runtime_vault_root();
    let runtime = ServiceRuntime::open(&db_path, &vault_root)?;
    runtime.store.verify_wal_mode()?;
    runtime.store.ensure_learning_mode_started(Utc::now())?;
    runtime.store.prune_expired_baseline(Utc::now())?;
    tracing::info!(
        path = %runtime.store.path().display(),
        journal_mode = %runtime.store.journal_mode()?,
        learning_mode = runtime.store.is_learning_mode(Utc::now())?,
        vault = %runtime.vault_root().display(),
        scorer = runtime.scorer.backend_name(),
        "Opened 7-day behavioral baseline, Tier 1 scorer, and containment vault"
    );
    let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));

    let ipc_runtime = Arc::clone(&runtime);
    tokio::spawn(async move {
        if let Err(err) = start_ipc_server(ipc_runtime).await {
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

        let outcome = {
            let mut guard = runtime
                .lock()
                .map_err(|_| anyhow::anyhow!("service runtime lock poisoned"))?;
            process_event(
                &mut guard,
                &event,
                PipelineObservation {
                    parent_image_name,
                    mutation_count_3s,
                    avg_entropy_3s,
                    opened_lsass_handle: false,
                    now,
                },
            )?
        };

        tracing::info!(
            event_id = %event.event_id,
            proc = %event.process.image_name,
            pid = event.process.pid,
            hits = outcome.decision.hits.len(),
            action = ?outcome.decision.action,
            fast_path = outcome.decision.fast_path_override,
            risk_score = outcome.risk_score,
            tier2_recommended = outcome.tier2_recommended,
            contained = outcome.containment.is_some(),
            "Captured normalized telemetry event"
        );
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
