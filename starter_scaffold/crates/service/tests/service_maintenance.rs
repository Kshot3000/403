//! Linux coverage for 403Service periodic hygiene: 7-day baseline pruning,
//! passive SQLite WAL checkpoints, 60-second process-tree eviction, and a
//! telemetry loop that survives a single bad event.
//!
//! Live 24h SCM soak, WAL sizing under ETW load, and sleep/resume timer
//! behavior still require a Windows 10/11 VM running `403Service`.

use chrono::{Duration, Utc};
use common::{EventType, IntegrityLevel, ProcessInfo, TelemetryEvent};
use rusqlite::Connection;
use service::baseline::{BaselineBinary, BaselineStore};
use service::scm::{
    run_event_loop_with_maintenance, run_maintenance_pass, MaintenanceConfig, ShutdownSignal,
};
use service::{ServiceRuntime, SharedProcessTreeGraph, SharedRuntime};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration as StdDuration;
use tokio::sync::mpsc;
use uuid::Uuid;

fn temp_path(prefix: &str, ext: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("{prefix}-{}.{ext}", Uuid::new_v4().simple()))
}

fn cleanup_sqlite(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
}

fn sample_binary(sha_byte: char) -> BaselineBinary {
    BaselineBinary {
        sha256: sha_byte.to_string().repeat(64),
        image_path: r"C:\Windows\System32\notepad.exe".to_string(),
        image_name: "notepad.exe".to_string(),
        is_signed: true,
        signer_name: Some("Microsoft Windows".to_string()),
    }
}

fn sample_event() -> TelemetryEvent {
    TelemetryEvent {
        event_id: Uuid::new_v4(),
        timestamp_utc: Utc::now(),
        event_type: EventType::ProcessStart,
        process: ProcessInfo {
            pid: 4242,
            ppid: 1000,
            image_name: "notepad.exe".into(),
            image_path: r"C:\Windows\System32\notepad.exe".into(),
            command_line: None,
            sha256: Some("a".repeat(64)),
            is_signed: true,
            signer_name: Some("Microsoft Windows".into()),
            integrity_level: Some(IntegrityLevel::Medium),
            lineage: vec!["explorer.exe".into(), "notepad.exe".into()],
        },
        metrics_window_60s: None,
        network_detail: None,
        script_detail: None,
    }
}

fn short_maintenance() -> MaintenanceConfig {
    MaintenanceConfig {
        baseline_interval: StdDuration::from_millis(40),
        process_tree_interval: StdDuration::from_millis(25),
    }
}

#[test]
fn maintenance_pass_prunes_expired_baseline_rows_and_keeps_fresh_ones() {
    let db = temp_path("403-maint-baseline", "sqlite");
    let vault = temp_path("403-maint-vault", "dir");
    let runtime = ServiceRuntime::open(&db, &vault).unwrap();
    let now = Utc::now();
    runtime
        .store
        .observe_binary(&sample_binary('a'), now - Duration::days(8))
        .unwrap();
    runtime
        .store
        .observe_binary(&sample_binary('b'), now - Duration::days(1))
        .unwrap();
    runtime
        .store
        .observe_domain("stale.test", now - Duration::days(8))
        .unwrap();
    runtime
        .store
        .observe_domain("fresh.test", now - Duration::days(1))
        .unwrap();

    let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));
    let tree = SharedProcessTreeGraph::new();
    let report = run_maintenance_pass(&runtime, &tree, now).unwrap();
    assert_eq!(report.baseline.binaries_removed, 1);
    assert_eq!(report.baseline.domains_removed, 1);
    {
        let guard = runtime.lock().unwrap();
        assert!(!guard.store.binary_seen(&"a".repeat(64)).unwrap());
        assert!(guard.store.binary_seen(&"b".repeat(64)).unwrap());
        assert!(!guard.store.domain_seen("stale.test").unwrap());
        assert!(guard.store.domain_seen("fresh.test").unwrap());
    }

    drop(runtime);
    cleanup_sqlite(&db);
    let _ = std::fs::remove_dir_all(vault);
}

#[test]
fn passive_wal_checkpoint_succeeds_while_concurrent_reads_run() {
    let db = temp_path("403-maint-wal", "sqlite");
    let store = Arc::new(BaselineStore::open(&db).unwrap());
    store.verify_wal_mode().unwrap();
    let now = Utc::now();
    store.observe_binary(&sample_binary('c'), now).unwrap();
    store.observe_domain("reader.test", now).unwrap();

    let reader_path = db.clone();
    let reader = thread::spawn(move || {
        let conn = Connection::open(&reader_path).expect("reader opens baseline");
        conn.busy_timeout(StdDuration::from_secs(2))
            .expect("reader busy timeout");
        conn.execute_batch("BEGIN DEFERRED")
            .expect("reader starts snapshot");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM baseline_domains", [], |row| {
                row.get(0)
            })
            .expect("concurrent reader query");
        thread::sleep(StdDuration::from_millis(30));
        conn.execute_batch("COMMIT").expect("reader commits");
        count
    });

    thread::sleep(StdDuration::from_millis(5));
    let report = store.checkpoint_wal_passive().unwrap();
    assert!(
        report.busy == 0 || report.busy == 1,
        "PASSIVE checkpoint must return a SQLite busy flag, got {}",
        report.busy
    );
    assert!(report.log_frames >= 0);
    assert!(report.checkpointed_frames >= 0);
    assert!(store.domain_seen("reader.test").unwrap());
    assert_eq!(reader.join().expect("reader thread"), 1);

    drop(store);
    cleanup_sqlite(&db);
}

#[tokio::test]
async fn event_loop_runs_maintenance_and_evicts_expired_process_tree_nodes() {
    let vault = temp_path("403-maint-loop-tree", "dir");
    let runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    runtime
        .store
        .ensure_learning_mode_started(Utc::now())
        .unwrap();
    let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));
    let tree = Arc::new(SharedProcessTreeGraph::new());
    let started = Utc::now() - Duration::seconds(120);
    tree.with_graph_mut(|graph| {
        graph.record_process_start(91, 1, "short.exe", r"C:\Temp\short.exe", None, started);
        graph.record_process_stop(91, started + Duration::seconds(1));
    });
    assert!(tree.with_graph(|graph| graph.get(91).is_some()));

    let (_tx, rx) = mpsc::channel(4);
    let signal = ShutdownSignal::new();
    let waiter = signal.subscribe();
    let loop_runtime = Arc::clone(&runtime);
    let loop_tree = Arc::clone(&tree);
    let handle = tokio::spawn(async move {
        run_event_loop_with_maintenance(loop_runtime, loop_tree, rx, waiter, short_maintenance())
            .await
    });

    let deadline = tokio::time::Instant::now() + StdDuration::from_secs(2);
    loop {
        if tree.with_graph(|graph| graph.get(91).is_none()) {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("expired process-tree node was not evicted during a quiet period");
        }
        tokio::time::sleep(StdDuration::from_millis(15)).await;
    }

    signal.trigger();
    let health = handle.await.unwrap().unwrap();
    assert!(
        health.maintenance_passes >= 1,
        "expected periodic maintenance ticks, got {health:?}"
    );
    assert!(health.last_maintenance_utc.is_some());
    let _ = std::fs::remove_dir_all(vault);
}

#[tokio::test]
async fn event_loop_survives_failing_event_and_drains_on_shutdown() {
    let db = temp_path("403-maint-loop-evt", "sqlite");
    let vault = temp_path("403-maint-loop-evt-vault", "dir");
    let runtime = ServiceRuntime::open(&db, &vault).unwrap();
    runtime
        .store
        .ensure_learning_mode_started(Utc::now())
        .unwrap();
    let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));
    let tree = Arc::new(SharedProcessTreeGraph::new());
    let (tx, rx) = mpsc::channel(8);
    let signal = ShutdownSignal::new();
    let waiter = signal.subscribe();
    let loop_runtime = Arc::clone(&runtime);
    let loop_tree = Arc::clone(&tree);
    let handle = tokio::spawn(async move {
        run_event_loop_with_maintenance(loop_runtime, loop_tree, rx, waiter, short_maintenance())
            .await
    });

    tx.send(sample_event()).await.unwrap();
    tokio::time::sleep(StdDuration::from_millis(40)).await;

    {
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE meta SET value = 'not-a-timestamp' WHERE key = 'learning_mode_started_utc'",
            [],
        )
        .unwrap();
    }
    tx.send(sample_event()).await.unwrap();
    tokio::time::sleep(StdDuration::from_millis(40)).await;

    {
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'learning_mode_started_utc'",
            [Utc::now().to_rfc3339()],
        )
        .unwrap();
    }
    tx.send(sample_event()).await.unwrap();
    tokio::time::sleep(StdDuration::from_millis(40)).await;

    signal.trigger();
    let health = handle.await.unwrap().unwrap();
    assert!(
        health.event_errors >= 1,
        "failing event should be counted, got {health:?}"
    );
    assert!(
        health.events_processed >= 2,
        "loop should keep processing after a bad event, got {health:?}"
    );
    assert!(health.maintenance_passes >= 1);

    drop(tx);
    drop(runtime);
    cleanup_sqlite(&db);
    let _ = std::fs::remove_dir_all(vault);
}
