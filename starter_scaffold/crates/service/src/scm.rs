//! Cross-platform service lifecycle, CLI modes, and Windows SCM integration.
//!
//! `403d.exe` registers as `403Service`. SCM stop/shutdown and console Ctrl+C
//! share one [`ShutdownSignal`] so the SQLite WAL baseline can checkpoint
//! before the process exits. Live Windows SCM start/stop still requires a
//! Windows 10/11 VM; the state machine, CLI parser, and shutdown path are
//! covered by Linux unit tests.

use crate::baseline::{BaselinePruneReport, WalCheckpointReport};
use crate::command_line::CommandLineCache;
use crate::file_scan::FileScanner;
use crate::ipc::start_ipc_server_with_shutdown;
use crate::runtime::{runtime_vault_root, ServiceRuntime, SharedRuntime};
use crate::{
    etw_collector, process_event, start_etw_pipeline, PipelineObservation, SharedProcessTreeGraph,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use common::{TelemetryEvent, BASELINE_DB_PATH, SERVICE_BINARY, SERVICE_NAME};
use std::ffi::OsStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::{interval_at, Instant, MissedTickBehavior};

/// Wait hint reported to SCM while `403Service` is starting.
pub const SERVICE_START_WAIT_HINT_MS: u32 = 15_000;
/// Wait hint reported to SCM while `403Service` is stopping.
pub const SERVICE_STOP_WAIT_HINT_MS: u32 = 10_000;
/// Non-zero exit code reported when `403Service` fails during boot.
pub const SERVICE_BOOT_FAILURE_EXIT_CODE: u32 = 1;

/// Operator-facing usage for `403d.exe`.
pub const CLI_USAGE: &str = "Usage: 403d [--console | --self-test]";

/// How `403d.exe` was invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliMode {
    /// Default: connect to the Windows Service Control Manager.
    Service,
    /// Interactive foreground run (`--console`) with Ctrl+C shutdown.
    Console,
    /// Isolated synthetic replay (`--self-test`).
    SelfTest,
}

/// Parse `403d` arguments after `argv[0]`.
///
/// No arguments selects [`CliMode::Service`]. `--console` and `--self-test`
/// are mutually exclusive and reject trailing arguments.
pub fn parse_cli_args<I, S>(args: I) -> Result<CliMode>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Ok(CliMode::Service);
    };
    ensure!(args.next().is_none(), "{CLI_USAGE}");
    if first.as_ref() == OsStr::new("--self-test") {
        Ok(CliMode::SelfTest)
    } else if first.as_ref() == OsStr::new("--console") {
        Ok(CliMode::Console)
    } else {
        bail!("{CLI_USAGE}")
    }
}

/// Service states tracked independently of Win32 so Linux CI can test them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceLifecycleState {
    Stopped,
    StartPending,
    Running,
    StopPending,
}

/// Result of a stop or shutdown request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopDisposition {
    /// The tracker moved into [`ServiceLifecycleState::StopPending`].
    Accepted,
    /// A stop was already in flight or the service was already stopped.
    Duplicate,
}

/// Validates `403Service` lifecycle transitions and monotonic checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceLifecycleTracker {
    state: ServiceLifecycleState,
    checkpoint: u32,
    exit_code: u32,
}

impl Default for ServiceLifecycleTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceLifecycleTracker {
    pub fn new() -> Self {
        Self {
            state: ServiceLifecycleState::Stopped,
            checkpoint: 0,
            exit_code: 0,
        }
    }

    pub fn state(&self) -> ServiceLifecycleState {
        self.state
    }

    pub fn checkpoint(&self) -> u32 {
        self.checkpoint
    }

    pub fn exit_code(&self) -> u32 {
        self.exit_code
    }

    /// `Stopped` -> `StartPending`. Checkpoints start at 1.
    pub fn begin_start(&mut self) -> Result<u32> {
        ensure!(
            self.state == ServiceLifecycleState::Stopped,
            "cannot start 403Service from {:?}",
            self.state
        );
        self.state = ServiceLifecycleState::StartPending;
        self.checkpoint = 1;
        self.exit_code = 0;
        Ok(self.checkpoint)
    }

    /// Advance a pending start or stop. Checkpoints are strictly monotonic.
    pub fn bump_checkpoint(&mut self) -> Result<u32> {
        ensure!(
            matches!(
                self.state,
                ServiceLifecycleState::StartPending | ServiceLifecycleState::StopPending
            ),
            "checkpoints advance only while 403Service is pending, not {:?}",
            self.state
        );
        self.checkpoint = self
            .checkpoint
            .checked_add(1)
            .ok_or_else(|| anyhow!("403Service checkpoint overflow"))?;
        Ok(self.checkpoint)
    }

    /// `StartPending` -> `Running`. Checkpoints reset to 0 while running.
    pub fn mark_running(&mut self) -> Result<()> {
        ensure!(
            self.state == ServiceLifecycleState::StartPending,
            "cannot mark 403Service running from {:?}",
            self.state
        );
        self.state = ServiceLifecycleState::Running;
        self.checkpoint = 0;
        self.exit_code = 0;
        Ok(())
    }

    /// Request a graceful stop. Duplicate stop/shutdown is idempotent.
    pub fn request_stop(&mut self) -> Result<StopDisposition> {
        match self.state {
            ServiceLifecycleState::Running | ServiceLifecycleState::StartPending => {
                self.state = ServiceLifecycleState::StopPending;
                self.checkpoint = 1;
                Ok(StopDisposition::Accepted)
            }
            ServiceLifecycleState::StopPending | ServiceLifecycleState::Stopped => {
                if self.state == ServiceLifecycleState::StopPending {
                    self.checkpoint = self
                        .checkpoint
                        .checked_add(1)
                        .ok_or_else(|| anyhow!("403Service checkpoint overflow"))?;
                }
                Ok(StopDisposition::Duplicate)
            }
        }
    }

    /// `StopPending` -> `Stopped` after a clean drain.
    pub fn mark_stopped(&mut self, exit_code: u32) -> Result<()> {
        ensure!(
            self.state == ServiceLifecycleState::StopPending,
            "cannot mark 403Service stopped from {:?}",
            self.state
        );
        self.state = ServiceLifecycleState::Stopped;
        self.checkpoint = 0;
        self.exit_code = exit_code;
        Ok(())
    }

    /// Startup failure: `StartPending` -> `Stopped` with a non-zero exit code.
    pub fn fail_boot(&mut self, exit_code: u32) -> Result<()> {
        ensure!(
            self.state == ServiceLifecycleState::StartPending,
            "boot failure is only valid from StartPending, not {:?}",
            self.state
        );
        ensure!(
            exit_code != 0,
            "startup failure must report a non-zero service exit code"
        );
        self.state = ServiceLifecycleState::Stopped;
        self.checkpoint = 0;
        self.exit_code = exit_code;
        Ok(())
    }
}

/// Shared shutdown trigger used by SCM stop/shutdown and console Ctrl+C.
#[derive(Clone, Debug)]
pub struct ShutdownSignal {
    tx: watch::Sender<bool>,
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownSignal {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx }
    }

    /// Subscribe a waiter that observes this signal.
    pub fn subscribe(&self) -> ShutdownWaiter {
        ShutdownWaiter {
            rx: self.tx.subscribe(),
        }
    }

    /// Fire the shutdown path. Repeated calls are idempotent.
    pub fn trigger(&self) {
        self.tx.send_replace(true);
    }

    pub fn is_triggered(&self) -> bool {
        *self.tx.borrow()
    }
}

/// Async waiter for [`ShutdownSignal`].
#[derive(Debug)]
pub struct ShutdownWaiter {
    rx: watch::Receiver<bool>,
}

impl ShutdownWaiter {
    /// Completes when shutdown is requested, including if it already fired.
    pub async fn wait(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        loop {
            if self.rx.changed().await.is_err() {
                return;
            }
            if *self.rx.borrow() {
                return;
            }
        }
    }
}

/// Production cadence for 7-day baseline prune + passive WAL checkpoint.
pub const DEFAULT_BASELINE_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// Production cadence for 60-second process-tree eviction during quiet periods.
pub const DEFAULT_PROCESS_TREE_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// Periodic hygiene intervals for a long-running `403Service`.
///
/// Production defaults keep SQLite WAL / baseline tables and the in-memory
/// process tree bounded across multi-day uptime. Tests may shorten either
/// interval without changing the maintenance logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaintenanceConfig {
    /// How often to prune expired baseline rows and checkpoint the WAL.
    pub baseline_interval: Duration,
    /// How often to evict expired 60-second process-tree nodes and samples.
    pub process_tree_interval: Duration,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            baseline_interval: DEFAULT_BASELINE_MAINTENANCE_INTERVAL,
            process_tree_interval: DEFAULT_PROCESS_TREE_PRUNE_INTERVAL,
        }
    }
}

impl MaintenanceConfig {
    fn sanitized(self) -> Self {
        Self {
            baseline_interval: nonzero_interval(
                self.baseline_interval,
                DEFAULT_BASELINE_MAINTENANCE_INTERVAL,
            ),
            process_tree_interval: nonzero_interval(
                self.process_tree_interval,
                DEFAULT_PROCESS_TREE_PRUNE_INTERVAL,
            ),
        }
    }
}

fn nonzero_interval(value: Duration, fallback: Duration) -> Duration {
    if value.is_zero() {
        fallback
    } else {
        value
    }
}

/// Result of one [`run_maintenance_pass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaintenanceReport {
    pub at: DateTime<Utc>,
    pub baseline: BaselinePruneReport,
    pub wal: WalCheckpointReport,
    pub process_tree_nodes_before: usize,
    pub process_tree_nodes_after: usize,
}

/// Live counters for the telemetry loop and periodic hygiene.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuntimeHealthSnapshot {
    pub events_processed: u64,
    /// Dequeued observations without a matching process lifetime.
    pub ownership_rejected: u64,
    pub event_errors: u64,
    /// Subset of processed events that required a log-only scoring fallback.
    pub scoring_failures: u64,
    pub maintenance_passes: u64,
    pub last_maintenance_utc: Option<DateTime<Utc>>,
    pub last_baseline_pruned: usize,
    pub last_wal_checkpointed_pages: i32,
}

/// Default on-disk SQLite baseline path for this process.
pub fn baseline_db_path() -> std::path::PathBuf {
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

/// Drive the telemetry loop until the collector ends or shutdown fires.
///
/// Uses the production [`MaintenanceConfig`] and continues after individual
/// event failures so a single malformed observation cannot tear down
/// `403Service`.
pub async fn run_event_loop(
    runtime: SharedRuntime,
    tree: Arc<SharedProcessTreeGraph>,
    rx: mpsc::Receiver<TelemetryEvent>,
    shutdown: ShutdownWaiter,
) -> Result<()> {
    run_event_loop_with_maintenance(runtime, tree, rx, shutdown, MaintenanceConfig::default())
        .await
        .map(|_| ())
}

/// Same as [`run_event_loop`], with configurable maintenance intervals and a
/// [`RuntimeHealthSnapshot`] returned on clean exit.
pub async fn run_event_loop_with_maintenance(
    runtime: SharedRuntime,
    tree: Arc<SharedProcessTreeGraph>,
    mut rx: mpsc::Receiver<TelemetryEvent>,
    mut shutdown: ShutdownWaiter,
    config: MaintenanceConfig,
) -> Result<RuntimeHealthSnapshot> {
    let config = config.sanitized();
    let mut health = RuntimeHealthSnapshot::default();
    let mut command_lines = CommandLineCache::new();
    let scanner = FileScanner::start(Arc::clone(&runtime));
    let mut baseline_tick = maintenance_ticker(config.baseline_interval);
    let mut tree_tick = maintenance_ticker(config.process_tree_interval);
    let mut guard_tick = maintenance_ticker(Duration::from_secs(1));

    loop {
        tokio::select! {
            biased;
            _ = shutdown.wait() => {
                tracing::info!(service = SERVICE_NAME, "Shutdown requested; leaving telemetry loop");
                break;
            }
            // Ransomware must not wait behind ordinary telemetry.
            mut event = tree.next_urgent() => {
                handle_event(&runtime, &tree, &mut event, &mut command_lines, &scanner, &mut health);
            }
            // Before telemetry, so that a busy PC can't keep a program frozen.
            _ = guard_tick.tick() => {
                if let Ok(mut guard) = runtime.lock() {
                    if let Err(err) = crate::guard::tick(&mut guard, Utc::now()) {
                        tracing::warn!(error = %err, "The AI guard's timer failed");
                    }
                }
            }
            event = rx.recv() => {
                let Some(mut event) = event else {
                    break;
                };
                handle_event(&runtime, &tree, &mut event, &mut command_lines, &scanner, &mut health);
            }
            _ = baseline_tick.tick() => {
                run_maintenance_tick(&runtime, &tree, Utc::now(), true, &mut health);
            }
            _ = tree_tick.tick() => {
                run_maintenance_tick(&runtime, &tree, Utc::now(), false, &mut health);
            }
        }
    }
    drop(scanner);
    stop_local_review(&runtime).await?;
    tracing::info!(
        events_processed = health.events_processed,
        ownership_rejected = health.ownership_rejected,
        scoring_failures = health.scoring_failures,
        event_errors = health.event_errors,
        "Telemetry loop stopped"
    );
    Ok(health)
}

// IPC can retain the runtime after collector EOF or a shutdown request.
// Never wait under its lock or report a clean exit on a stalled teardown.
async fn stop_local_review(runtime: &SharedRuntime) -> Result<()> {
    let stopped = runtime
        .lock()
        .map_err(|_| anyhow!("service runtime lock poisoned"))?
        .triage
        .stop_and_wait();
    tokio::time::timeout(Duration::from_secs(2), stopped)
        .await
        .context("local review did not stop within two seconds")
}

fn maintenance_ticker(period: Duration) -> tokio::time::Interval {
    let mut ticker = interval_at(Instant::now() + period, period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker
}

fn run_maintenance_tick(
    runtime: &SharedRuntime,
    tree: &SharedProcessTreeGraph,
    now: DateTime<Utc>,
    full_baseline_pass: bool,
    health: &mut RuntimeHealthSnapshot,
) {
    if full_baseline_pass {
        match run_maintenance_pass(runtime, tree, now) {
            Ok(report) => {
                health.maintenance_passes = health.maintenance_passes.saturating_add(1);
                health.last_maintenance_utc = Some(report.at);
                health.last_baseline_pruned = report.baseline.total_removed();
                health.last_wal_checkpointed_pages = report.wal.checkpointed_frames;
                tracing::info!(
                    binaries_removed = report.baseline.binaries_removed,
                    domains_removed = report.baseline.domains_removed,
                    wal_busy = report.wal.busy,
                    wal_log_frames = report.wal.log_frames,
                    wal_checkpointed_frames = report.wal.checkpointed_frames,
                    process_tree_nodes_before = report.process_tree_nodes_before,
                    process_tree_nodes_after = report.process_tree_nodes_after,
                    "Completed 403Service baseline and WAL maintenance pass"
                );
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "403Service baseline maintenance pass failed; continuing protection loop"
                );
            }
        }
        return;
    }

    prune_process_tree(tree, now);
    health.maintenance_passes = health.maintenance_passes.saturating_add(1);
    health.last_maintenance_utc = Some(now);
}

/// Prune expired >7-day baseline rows, passively checkpoint the WAL, and
/// evict expired 60-second process-tree entries.
pub fn run_maintenance_pass(
    runtime: &SharedRuntime,
    tree: &SharedProcessTreeGraph,
    now: DateTime<Utc>,
) -> Result<MaintenanceReport> {
    let process_tree_nodes_before = tree.with_graph(|graph| graph.len());
    prune_process_tree(tree, now);
    let process_tree_nodes_after = tree.with_graph(|graph| graph.len());

    let guard = runtime
        .lock()
        .map_err(|_| anyhow!("service runtime lock poisoned"))?;
    let baseline = guard.store.prune_expired_baseline_report(now)?;
    let wal = guard.store.checkpoint_wal_passive()?;
    guard.guard.prune(now)?;
    Ok(MaintenanceReport {
        at: now,
        baseline,
        wal,
        process_tree_nodes_before,
        process_tree_nodes_after,
    })
}

fn prune_process_tree(tree: &SharedProcessTreeGraph, now: DateTime<Utc>) {
    tree.with_graph_mut(|graph| graph.prune(now));
}

enum EventResult {
    Processed { scoring_failed: bool },
    OwnershipRejected,
}

/// What became of the program behind a queued event.
enum Owner {
    Running,
    Exited,
    /// It ended, and its PID went to a newer program.
    Replaced,
}

fn handle_event(
    runtime: &SharedRuntime,
    tree: &SharedProcessTreeGraph,
    event: &mut TelemetryEvent,
    command_lines: &mut CommandLineCache,
    scanner: &FileScanner,
    health: &mut RuntimeHealthSnapshot,
) {
    match process_one_event(runtime, tree, event, command_lines) {
        Ok(EventResult::OwnershipRejected) => {
            health.ownership_rejected = health.ownership_rejected.saturating_add(1);
        }
        Ok(EventResult::Processed { scoring_failed }) => {
            scanner.offer(event);
            if scoring_failed {
                health.scoring_failures = health.scoring_failures.saturating_add(1);
                if health.scoring_failures.is_power_of_two() {
                    tracing::warn!(
                        scoring_failures = health.scoring_failures,
                        "Tier 1 score unavailable, using log-only heuristic for affected events"
                    );
                }
            }
            health.events_processed = health.events_processed.saturating_add(1);
        }
        Err(err) => {
            health.event_errors = health.event_errors.saturating_add(1);
            tracing::warn!(
                event_id = %event.event_id,
                error = %err,
                event_errors = health.event_errors,
                "Telemetry event failed; continuing 403Service protection loop"
            );
        }
    }
}

fn process_one_event(
    runtime: &SharedRuntime,
    tree: &SharedProcessTreeGraph,
    event: &mut TelemetryEvent,
    command_lines: &mut CommandLineCache,
) -> Result<EventResult> {
    // The worker can advance the tree while telemetry waits in the queue.
    // Missing context must not be interpreted as zero mutations.
    let context = tree.with_graph_mut(|graph| {
        let process = &event.process;
        let at = event.timestamp_utc;
        // A short program can end, and its PID go to another one, while its start
        // waits here. The start itself says all there is to know, and the program
        // can't have changed any file by then.
        if event.event_type == common::EventType::ProcessStart
            && graph
                .get(process.pid)
                .is_some_and(|node| node.started_at > at)
        {
            let parent = process.lineage.iter().rev().nth(1).cloned();
            return Some((Owner::Replaced, at, (parent, 0, 0.0)));
        }
        let node = graph.get(process.pid)?;
        if !node.active_at(at)
            || node.parent_pid != process.ppid
            || node.image_name != process.image_name
            || node.image_path != process.image_path
            || (event.event_type == common::EventType::ProcessStart && node.started_at != at)
            || (event.event_type == common::EventType::ProcessStop && node.stopped_at != Some(at))
        {
            return None;
        }
        let owner = match node.stopped_at {
            Some(_) => Owner::Exited,
            None => Owner::Running,
        };
        Some((
            owner,
            node.started_at,
            graph.guardrail_context(process.pid, process.ppid, at),
        ))
    });
    let Some((owner, started_at, (parent_image_name, mutation_count_3s, avg_entropy_3s))) = context
    else {
        return Ok(EventResult::OwnershipRejected);
    };
    // Kernel-Process starts omit CommandLine. Attach a lifetime-pinned value
    // before guardrails and Tier 1 so encoded PowerShell and vssadmin rules
    // can see live arguments. Query failures stay empty.
    command_lines.attach(event, started_at);
    let observation = PipelineObservation {
        parent_image_name,
        mutation_count_3s,
        avg_entropy_3s,
        opened_lsass_handle: false,
        now: Utc::now(),
    };
    let outcome = {
        let mut guard = runtime
            .lock()
            .map_err(|_| anyhow!("service runtime lock poisoned"))?;
        match owner {
            Owner::Running => process_event(&mut guard, event, observation)?,
            Owner::Exited => {
                crate::pipeline::process_historical_event(&mut guard, event, observation)?
            }
            Owner::Replaced => {
                crate::pipeline::process_replaced_start(&mut guard, event, observation)?
            }
        }
    };

    tracing::info!(
        event_id = %event.event_id,
        proc = %event.process.image_name,
        pid = event.process.pid,
        hits = outcome.decision.hits.len(),
        action = ?outcome.decision.action,
        fast_path = outcome.decision.fast_path_override,
        risk_score = outcome.risk_score,
        scoring_failed = outcome.scoring_failed,
        tier2_recommended = outcome.tier2_recommended,
        contained = outcome.containment.is_some(),
        "Captured normalized telemetry event"
    );
    Ok(EventResult::Processed {
        scoring_failed: outcome.scoring_failed,
    })
}

/// Open the baseline, start IPC and the collector, then drain on shutdown.
///
/// Existing public entry points (`start_ipc_server`, `start_etw_pipeline`,
/// [`ServiceRuntime`]) stay unchanged. Shutdown checkpoints the SQLite WAL.
pub async fn run_service_with_shutdown(shutdown: ShutdownSignal) -> Result<()> {
    run_service_with_shutdown_ready(shutdown, || Ok(())).await
}

/// Same as [`run_service_with_shutdown`], with a hook invoked after the
/// baseline is open and before the telemetry loop. SCM uses this to report
/// `SERVICE_RUNNING` only after boot succeeds.
pub async fn run_service_with_shutdown_ready(
    shutdown: ShutdownSignal,
    on_ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    etw_collector::require_live_collector()?;
    tracing::info!(service = SERVICE_NAME, "{SERVICE_NAME} booting...");

    let db_path = baseline_db_path();
    let vault_root = runtime_vault_root();
    let mut runtime = ServiceRuntime::open(&db_path, &vault_root)?;
    let tree = Arc::new(SharedProcessTreeGraph::new());
    runtime.lineages.bind(&tree);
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
    on_ready()?;
    let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));

    let ipc_runtime = Arc::clone(&runtime);
    let ipc_waiter = shutdown.subscribe();
    let ipc_handle = tokio::spawn(async move {
        if let Err(err) = start_ipc_server_with_shutdown(ipc_runtime, ipc_waiter).await {
            tracing::error!("IPC server error: {err:?}");
        }
    });

    let (tx, rx) = mpsc::channel(4096);
    let collector_handle = tokio::spawn({
        let tree = Arc::clone(&tree);
        async move { start_etw_pipeline(tree, tx).await }
    });

    let loop_result = run_event_loop(
        Arc::clone(&runtime),
        Arc::clone(&tree),
        rx,
        shutdown.subscribe(),
    )
    .await;

    shutdown.trigger();
    let _ = ipc_handle.await;

    let mut collector_handle = collector_handle;
    let collector_result = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        &mut collector_handle,
    )
    .await
    {
        Ok(join) => join.context("collector task panicked")?,
        Err(_) => {
            collector_handle.abort();
            tracing::warn!(
                service = SERVICE_NAME,
                "Collector did not stop within 5s after shutdown"
            );
            Ok(())
        }
    };

    checkpoint_runtime(&runtime)?;
    loop_result?;
    collector_result?;
    tracing::info!(service = SERVICE_NAME, "{SERVICE_NAME} stopped cleanly");
    Ok(())
}

fn checkpoint_runtime(runtime: &SharedRuntime) -> Result<()> {
    let guard = runtime
        .lock()
        .map_err(|_| anyhow!("service runtime lock poisoned"))?;
    let report = guard.store.checkpoint_wal()?;
    tracing::info!(
        busy = report.busy,
        log_frames = report.log_frames,
        checkpointed_frames = report.checkpointed_frames,
        "Checkpointed SQLite WAL baseline"
    );
    Ok(())
}

/// Interactive `--console` run. Ctrl+C uses the same [`ShutdownSignal`] as SCM.
pub async fn run_console_with_ctrl_c() -> Result<()> {
    let shutdown = ShutdownSignal::new();
    let trigger = shutdown.clone();
    tokio::spawn(async move {
        match tokio::signal::ctrl_c().await {
            Ok(()) => {
                tracing::info!("Ctrl+C received; shutting down {SERVICE_NAME}");
                trigger.trigger();
            }
            Err(err) => tracing::error!("failed to listen for Ctrl+C: {err}"),
        }
    });
    run_service_with_shutdown(shutdown).await
}

/// Non-Windows default mode: SCM is unavailable, so fail closed with a hint.
pub fn non_windows_service_mode_error() -> anyhow::Error {
    anyhow!(
        "Live ETW collection is unavailable in this build. {SERVICE_NAME} SCM dispatch is Windows-only. Run {SERVICE_BINARY} --console for an interactive Windows session, or {SERVICE_BINARY} --self-test for isolated synthetic replay."
    )
}

/// Connect `403d.exe` to the Windows Service Control Manager as `403Service`.
#[cfg(windows)]
pub fn run_scm_dispatcher() -> Result<()> {
    windows_scm::run_dispatcher()
}

#[cfg(windows)]
mod windows_scm {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, NO_ERROR,
    };
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static SERVICE_CONTEXT: Mutex<Option<WindowsServiceContext>> = Mutex::new(None);

    struct WindowsServiceContext {
        tracker: ServiceLifecycleTracker,
        shutdown: ShutdownSignal,
    }

    pub fn run_dispatcher() -> Result<()> {
        let mut service_name: Vec<u16> = SERVICE_NAME.encode_utf16().chain(Some(0)).collect();
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: service_name.as_mut_ptr(),
                lpServiceProc: Some(service_main as unsafe extern "system" fn(u32, *mut *mut u16)),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
                bail!(
                    "{SERVICE_BINARY} was started outside the Service Control Manager (error 1063 ERROR_FAILED_SERVICE_CONTROLLER_CONNECT). Start {SERVICE_NAME} with `sc start {SERVICE_NAME}` or the MSI installer, or run `{SERVICE_BINARY} --console` for an interactive session."
                );
            }
            bail!("StartServiceCtrlDispatcherW failed for {SERVICE_NAME} (Win32 error {err})");
        }
        Ok(())
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        if let Err(err) = run_service_main() {
            tracing::error!(service = SERVICE_NAME, "403Service failed: {err:?}");
        }
    }

    fn run_service_main() -> Result<()> {
        let mut service_name: Vec<u16> = SERVICE_NAME.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                service_name.as_mut_ptr(),
                Some(service_handler),
                std::ptr::null(),
            )
        };
        if handle.is_null() {
            let err = unsafe { GetLastError() };
            bail!("RegisterServiceCtrlHandlerExW failed for {SERVICE_NAME} (Win32 error {err})");
        }
        STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);

        let shutdown = ShutdownSignal::new();
        {
            let mut slot = SERVICE_CONTEXT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut tracker = ServiceLifecycleTracker::new();
            tracker.begin_start()?;
            *slot = Some(WindowsServiceContext {
                tracker,
                shutdown: shutdown.clone(),
            });
        }
        report_status()?;

        tracing_subscriber::fmt::init();
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                fail_boot_and_report(SERVICE_BOOT_FAILURE_EXIT_CODE)?;
                return Err(err).context("failed to start 403Service Tokio runtime");
            }
        };

        let boot = runtime.block_on(async {
            run_service_with_shutdown_ready(shutdown.clone(), mark_running_and_report).await
        });

        match boot {
            Ok(()) => {
                let _ = request_stop_and_report();
                finish_stopped(0)?;
                Ok(())
            }
            Err(err) => {
                let started_running = SERVICE_CONTEXT
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                    .map(|ctx| ctx.tracker.state() == ServiceLifecycleState::Running)
                    .unwrap_or(false);
                if started_running {
                    let _ = request_stop_and_report();
                    finish_stopped(SERVICE_BOOT_FAILURE_EXIT_CODE)?;
                } else {
                    fail_boot_and_report(SERVICE_BOOT_FAILURE_EXIT_CODE)?;
                }
                Err(err)
            }
        }
    }

    fn mark_running_and_report() -> Result<()> {
        {
            let mut slot = SERVICE_CONTEXT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(ctx) = slot.as_mut() else {
                bail!("{SERVICE_NAME} SCM context missing during start");
            };
            ctx.tracker.mark_running()?;
        }
        report_status()
    }

    unsafe extern "system" fn service_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                let _ = request_stop_and_report();
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => {
                let _ = report_status();
                NO_ERROR
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    fn request_stop_and_report() -> Result<()> {
        {
            let mut slot = SERVICE_CONTEXT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(ctx) = slot.as_mut() else {
                return Ok(());
            };
            let _ = ctx.tracker.request_stop()?;
            ctx.shutdown.trigger();
        }
        report_status()
    }

    fn finish_stopped(exit_code: u32) -> Result<()> {
        {
            let mut slot = SERVICE_CONTEXT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(ctx) = slot.as_mut() {
                if ctx.tracker.state() == ServiceLifecycleState::Running {
                    let _ = ctx.tracker.request_stop()?;
                }
                if ctx.tracker.state() == ServiceLifecycleState::StopPending {
                    ctx.tracker.mark_stopped(exit_code)?;
                }
            }
        }
        report_status()
    }

    fn fail_boot_and_report(exit_code: u32) -> Result<()> {
        {
            let mut slot = SERVICE_CONTEXT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(ctx) = slot.as_mut() {
                if ctx.tracker.state() == ServiceLifecycleState::StartPending {
                    ctx.tracker.fail_boot(exit_code)?;
                } else if ctx.tracker.state() != ServiceLifecycleState::Stopped {
                    let _ = ctx.tracker.request_stop();
                    let _ = ctx.tracker.mark_stopped(exit_code);
                }
            }
        }
        report_status()
    }

    fn report_status() -> Result<()> {
        let handle = STATUS_HANDLE.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
        if handle.is_null() {
            return Ok(());
        }
        let status = {
            let slot = SERVICE_CONTEXT
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(ctx) = slot.as_ref() else {
                return Ok(());
            };
            status_from_tracker(&ctx.tracker)
        };
        let ok = unsafe { SetServiceStatus(handle, &status) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            bail!("SetServiceStatus failed for {SERVICE_NAME} (Win32 error {err})");
        }
        Ok(())
    }

    fn status_from_tracker(tracker: &ServiceLifecycleTracker) -> SERVICE_STATUS {
        let (current, accepted, wait_hint, win32_exit) = match tracker.state() {
            ServiceLifecycleState::StartPending => {
                (SERVICE_START_PENDING, 0, SERVICE_START_WAIT_HINT_MS, 0)
            }
            ServiceLifecycleState::Running => (
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
                0,
            ),
            ServiceLifecycleState::StopPending => {
                (SERVICE_STOP_PENDING, 0, SERVICE_STOP_WAIT_HINT_MS, 0)
            }
            ServiceLifecycleState::Stopped => (SERVICE_STOPPED, 0, 0, tracker.exit_code()),
        };
        SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: current,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: win32_exit,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: tracker.checkpoint(),
            dwWaitHint: wait_hint,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::BaselineStore;
    use common::{EventType, IntegrityLevel, ProcessInfo};
    use uuid::Uuid;

    #[test]
    fn cli_defaults_to_service_and_accepts_console_and_self_test() {
        assert_eq!(
            parse_cli_args(Vec::<&str>::new()).unwrap(),
            CliMode::Service
        );
        assert_eq!(parse_cli_args(["--console"]).unwrap(), CliMode::Console);
        assert_eq!(parse_cli_args(["--self-test"]).unwrap(), CliMode::SelfTest);
    }

    #[test]
    fn cli_rejects_unknown_combined_and_trailing_arguments() {
        assert!(parse_cli_args(["--help"]).is_err());
        assert!(parse_cli_args(["--console", "--self-test"]).is_err());
        assert!(parse_cli_args(["--self-test", "--console"]).is_err());
        assert!(parse_cli_args(["--self-test", "extra"]).is_err());
        assert!(parse_cli_args(["console"]).is_err());
        let err = parse_cli_args(["--unknown"]).unwrap_err().to_string();
        assert!(err.contains(CLI_USAGE));
    }

    #[test]
    fn lifecycle_start_run_stop_sequence_is_monotonic() {
        let mut tracker = ServiceLifecycleTracker::new();
        assert_eq!(tracker.state(), ServiceLifecycleState::Stopped);
        assert_eq!(tracker.begin_start().unwrap(), 1);
        assert_eq!(tracker.state(), ServiceLifecycleState::StartPending);
        assert_eq!(tracker.bump_checkpoint().unwrap(), 2);
        tracker.mark_running().unwrap();
        assert_eq!(tracker.state(), ServiceLifecycleState::Running);
        assert_eq!(tracker.checkpoint(), 0);
        assert_eq!(tracker.request_stop().unwrap(), StopDisposition::Accepted);
        assert_eq!(tracker.state(), ServiceLifecycleState::StopPending);
        assert_eq!(tracker.checkpoint(), 1);
        tracker.mark_stopped(0).unwrap();
        assert_eq!(tracker.state(), ServiceLifecycleState::Stopped);
        assert_eq!(tracker.exit_code(), 0);
    }

    #[test]
    fn duplicate_stop_is_idempotent_and_advances_pending_checkpoint() {
        let mut tracker = ServiceLifecycleTracker::new();
        tracker.begin_start().unwrap();
        tracker.mark_running().unwrap();
        assert_eq!(tracker.request_stop().unwrap(), StopDisposition::Accepted);
        assert_eq!(tracker.request_stop().unwrap(), StopDisposition::Duplicate);
        assert_eq!(tracker.state(), ServiceLifecycleState::StopPending);
        assert_eq!(tracker.checkpoint(), 2);
        tracker.mark_stopped(0).unwrap();
        assert_eq!(tracker.request_stop().unwrap(), StopDisposition::Duplicate);
        assert_eq!(tracker.state(), ServiceLifecycleState::Stopped);
    }

    #[test]
    fn boot_failure_lands_in_stopped_with_nonzero_exit() {
        let mut tracker = ServiceLifecycleTracker::new();
        tracker.begin_start().unwrap();
        assert!(tracker.fail_boot(0).is_err());
        tracker.fail_boot(SERVICE_BOOT_FAILURE_EXIT_CODE).unwrap();
        assert_eq!(tracker.state(), ServiceLifecycleState::Stopped);
        assert_eq!(tracker.exit_code(), SERVICE_BOOT_FAILURE_EXIT_CODE);
        assert_eq!(tracker.checkpoint(), 0);
    }

    #[test]
    fn invalid_lifecycle_transitions_are_rejected() {
        let mut tracker = ServiceLifecycleTracker::new();
        assert!(tracker.mark_running().is_err());
        assert!(tracker.mark_stopped(0).is_err());
        assert!(tracker.fail_boot(1).is_err());
        tracker.begin_start().unwrap();
        assert!(tracker.begin_start().is_err());
        tracker.mark_running().unwrap();
        assert!(tracker.bump_checkpoint().is_err());
        assert!(tracker.fail_boot(1).is_err());
    }

    #[tokio::test]
    async fn shutdown_signal_unblocks_waiters_and_is_idempotent() {
        let signal = ShutdownSignal::new();
        let mut waiter = signal.subscribe();
        assert!(!signal.is_triggered());
        signal.trigger();
        signal.trigger();
        waiter.wait().await;
        assert!(signal.is_triggered());

        let mut late = signal.subscribe();
        late.wait().await;
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_review_times_out_without_holding_runtime_or_allowing_restart() {
        let vault = std::env::temp_dir().join(format!("403-stall-{}", Uuid::new_v4().simple()));
        let mut service = ServiceRuntime::open_in_memory(&vault).unwrap();
        let factory = || inference::Tier2Engine::new(inference::MockTier2Backend::default());
        // Hold the future without polling it to simulate a stalled executor.
        let stalled = service.triage.review_worker(factory).unwrap();
        let runtime = Arc::new(Mutex::new(service));
        let shared = runtime.clone();
        let shutdown = tokio::spawn(async move { stop_local_review(&shared).await });
        tokio::task::yield_now().await;
        assert!(!shutdown.is_finished());
        {
            let mut service = runtime.try_lock().expect("shutdown released runtime");
            assert_eq!(service.triage.health().state, common::ipc::ReviewState::Off);
            assert!(service.triage.review_worker(factory).is_none());
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        let err = shutdown.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("local review did not stop"));
        assert!(runtime
            .lock()
            .unwrap()
            .triage
            .review_worker(factory)
            .is_none());
        drop(stalled);
        stop_local_review(&runtime).await.unwrap();
        let next = runtime
            .lock()
            .unwrap()
            .triage
            .review_worker(factory)
            .unwrap();
        drop(next);
        drop(runtime);
        let _ = std::fs::remove_dir_all(vault);
    }

    #[tokio::test]
    async fn event_loop_exits_when_shutdown_fires() {
        check_review_shutdown(false).await;
    }

    #[tokio::test]
    async fn collector_eof_also_stops_review_with_runtime_still_shared() {
        check_review_shutdown(true).await;
    }

    async fn check_review_shutdown(collector_eof: bool) {
        let vault = std::env::temp_dir().join(format!("403-scm-{}", Uuid::new_v4().simple()));
        let runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        runtime
            .store
            .ensure_learning_mode_started(Utc::now())
            .unwrap();
        let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));
        let review = runtime
            .lock()
            .unwrap()
            .triage
            .review_worker(|| -> inference::Tier2Engine<inference::MockTier2Backend> {
                panic!("idle shutdown must not instantiate a model")
            })
            .unwrap();
        let review = tokio::spawn(review);
        let tree = Arc::new(SharedProcessTreeGraph::new());
        let (tx, rx) = mpsc::channel(4);
        let signal = ShutdownSignal::new();
        let waiter = signal.subscribe();
        let loop_runtime = Arc::clone(&runtime);
        let handle =
            tokio::spawn(async move { run_event_loop(loop_runtime, tree, rx, waiter).await });
        if collector_eof {
            drop(tx);
        } else {
            signal.trigger();
        }
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            runtime.lock().unwrap().triage.health().state,
            common::ipc::ReviewState::Off
        );
        let stats = tokio::time::timeout(std::time::Duration::from_secs(1), review)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stats, crate::triage::worker::WorkerStats::default());
        let _ = std::fs::remove_dir_all(vault);
    }

    #[test]
    fn a_start_is_judged_even_when_its_pid_was_given_to_another_program() {
        let vault = std::env::temp_dir().join(format!("403-scm-pid-{}", Uuid::new_v4().simple()));
        let runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        let now = Utc::now();
        runtime.store.ensure_learning_mode_started(now).unwrap();
        let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));
        let tree = SharedProcessTreeGraph::new();
        let start = |image: &str, at| {
            let mut event = sample_event();
            event.event_type = common::EventType::ProcessStart;
            event.timestamp_utc = at;
            event.process.image_name = image.to_string();
            event.process.image_path = format!(r"C:\Users\Public\{image}");
            event.process.lineage = vec!["winword.exe".into(), image.to_string()];
            event
        };
        let mut queued = start("powershell.exe", now);
        let newer = start("notepad.exe", now + chrono::Duration::seconds(1));
        for event in [&queued, &newer] {
            let process = &event.process;
            tree.with_graph_mut(|graph| {
                graph.record_process_start(
                    process.pid,
                    process.ppid,
                    process.image_name.clone(),
                    process.image_path.clone(),
                    None,
                    event.timestamp_utc,
                )
            });
        }
        let mut lines = CommandLineCache::default();
        let result = process_one_event(&runtime, &tree, &mut queued, &mut lines).unwrap();
        assert!(matches!(result, EventResult::Processed { .. }));
        // Its parent still counts: Word started PowerShell.
        let alerts = runtime.lock().unwrap().store.list_alerts(10).unwrap();
        assert!(alerts
            .iter()
            .any(|alert| alert.rule_id == "office_browser_lolbin_spawn"));
        // What can't be tied to its program is still left out.
        queued.event_type = common::EventType::FileWriteBurst;
        let result = process_one_event(&runtime, &tree, &mut queued, &mut lines).unwrap();
        assert!(matches!(result, EventResult::OwnershipRejected));
        let _ = std::fs::remove_dir_all(vault);
    }

    #[tokio::test]
    async fn event_loop_processes_then_stops_on_shutdown() {
        let vault = std::env::temp_dir().join(format!("403-scm-evt-{}", Uuid::new_v4().simple()));
        let runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        runtime
            .store
            .ensure_learning_mode_started(Utc::now())
            .unwrap();
        let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));
        let tree = Arc::new(SharedProcessTreeGraph::new());
        let event = sample_event();
        tree.with_graph_mut(|g| {
            g.record_process_start(
                event.process.pid,
                event.process.ppid,
                event.process.image_name.clone(),
                event.process.image_path.clone(),
                None,
                event.timestamp_utc,
            )
        });
        let (tx, rx) = mpsc::channel(4);
        let signal = ShutdownSignal::new();
        let waiter = signal.subscribe();
        let loop_runtime = Arc::clone(&runtime);
        let handle =
            tokio::spawn(async move { run_event_loop(loop_runtime, tree, rx, waiter).await });
        tx.send(event).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        signal.trigger();
        handle.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(vault);
    }

    #[test]
    fn wal_checkpoint_survives_reopen() {
        let path = std::env::temp_dir().join(format!("403-wal-{}.sqlite", Uuid::new_v4()));
        let store = BaselineStore::open(&path).unwrap();
        store.verify_wal_mode().unwrap();
        store.observe_domain("checkpoint.test", Utc::now()).unwrap();
        let report = store.checkpoint_wal().unwrap();
        assert_eq!(report.busy, 0);
        drop(store);

        let reopened = BaselineStore::open(&path).unwrap();
        assert!(reopened.domain_seen("checkpoint.test").unwrap());
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn maintenance_config_defaults_match_production_cadence() {
        let config = MaintenanceConfig::default();
        assert_eq!(
            config.baseline_interval,
            DEFAULT_BASELINE_MAINTENANCE_INTERVAL
        );
        assert_eq!(
            config.process_tree_interval,
            DEFAULT_PROCESS_TREE_PRUNE_INTERVAL
        );
        assert_eq!(
            DEFAULT_BASELINE_MAINTENANCE_INTERVAL,
            Duration::from_secs(15 * 60)
        );
        assert_eq!(DEFAULT_PROCESS_TREE_PRUNE_INTERVAL, Duration::from_secs(60));
    }

    #[test]
    fn maintenance_pass_prunes_expired_baseline_and_process_tree() {
        let vault = std::env::temp_dir().join(format!("403-maint-{}", Uuid::new_v4().simple()));
        let runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        let now = Utc::now();
        runtime
            .store
            .observe_domain("stale.test", now - chrono::Duration::days(8))
            .unwrap();
        runtime
            .store
            .observe_domain("fresh.test", now - chrono::Duration::days(1))
            .unwrap();
        let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));
        let tree = SharedProcessTreeGraph::new();
        let started = now - chrono::Duration::seconds(120);
        tree.with_graph_mut(|graph| {
            graph.record_process_start(77, 1, "short.exe", r"C:\Temp\short.exe", None, started);
            graph.record_process_stop(77, started + chrono::Duration::seconds(1));
        });
        assert!(tree.with_graph(|graph| graph.get(77).is_some()));

        let report = run_maintenance_pass(&runtime, &tree, now).unwrap();
        assert_eq!(report.baseline.domains_removed, 1);
        assert_eq!(report.baseline.binaries_removed, 0);
        assert_eq!(report.process_tree_nodes_before, 1);
        assert_eq!(report.process_tree_nodes_after, 0);
        {
            let guard = runtime.lock().unwrap();
            assert!(!guard.store.domain_seen("stale.test").unwrap());
            assert!(guard.store.domain_seen("fresh.test").unwrap());
        }
        let _ = std::fs::remove_dir_all(vault);
    }

    const ENCODED_PS: &str = "powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AZQB4AGEAbQBwAGwAZQAuAHQAZQBzAHQALwBhACcAKQA=";

    struct ResetCommandLine(u32);
    impl Drop for ResetCommandLine {
        fn drop(&mut self) {
            crate::command_line::set_test_command_line(self.0, None);
        }
    }

    fn start_without_command_line(
        pid: u32,
        name: &str,
        path: &str,
        at: DateTime<Utc>,
    ) -> TelemetryEvent {
        TelemetryEvent {
            event_id: Uuid::new_v4(),
            timestamp_utc: at,
            event_type: EventType::ProcessStart,
            process: ProcessInfo {
                pid,
                ppid: 1000,
                image_name: name.into(),
                image_path: path.into(),
                command_line: None,
                sha256: None,
                is_signed: true,
                signer_name: Some("Microsoft Windows".into()),
                integrity_level: Some(IntegrityLevel::Medium),
                lineage: vec!["explorer.exe".into(), name.into()],
            },
            metrics_window_60s: None,
            network_detail: None,
            script_detail: None,
        }
    }

    async fn score_start(
        event: TelemetryEvent,
        wait_for_rule: Option<&str>,
    ) -> Vec<common::ipc::AlertRecord> {
        let vault = std::env::temp_dir().join(format!("403-cmdline-{}", Uuid::new_v4().simple()));
        let runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        runtime
            .store
            .ensure_learning_mode_started(Utc::now())
            .unwrap();
        let runtime: SharedRuntime = Arc::new(Mutex::new(runtime));
        let tree = Arc::new(SharedProcessTreeGraph::new());
        tree.with_graph_mut(|graph| {
            graph.record_process_start(
                event.process.pid,
                event.process.ppid,
                event.process.image_name.clone(),
                event.process.image_path.clone(),
                None,
                event.timestamp_utc,
            )
        });
        let (tx, rx) = mpsc::channel(4);
        let signal = ShutdownSignal::new();
        let waiter = signal.subscribe();
        let loop_runtime = Arc::clone(&runtime);
        let handle =
            tokio::spawn(async move { run_event_loop(loop_runtime, tree, rx, waiter).await });
        tx.send(event).await.unwrap();
        if let Some(rule) = wait_for_rule {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                let alerts = runtime.lock().unwrap().store.list_alerts(8).unwrap();
                if alerts.iter().any(|alert| alert.rule_id == rule)
                    || tokio::time::Instant::now() >= deadline
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
        signal.trigger();
        handle.await.unwrap().unwrap();
        let alerts = runtime.lock().unwrap().store.list_alerts(8).unwrap();
        let _ = std::fs::remove_dir_all(vault);
        alerts
    }

    #[tokio::test]
    async fn injected_encoded_powershell_start_trips_guardrail() {
        let pid = 92001;
        let _reset = ResetCommandLine(pid);
        crate::command_line::set_test_command_line(pid, Some(ENCODED_PS));
        let event = start_without_command_line(
            pid,
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Utc::now(),
        );
        let alerts = score_start(event, Some("encoded_powershell_entropy")).await;
        assert!(
            alerts
                .iter()
                .any(|alert| alert.rule_id == "encoded_powershell_entropy"),
            "live start without a Kernel-Process command line must still score encoded PowerShell: {alerts:?}"
        );
    }

    #[tokio::test]
    async fn injected_vssadmin_start_trips_credential_access() {
        let pid = 92002;
        let _reset = ResetCommandLine(pid);
        crate::command_line::set_test_command_line(
            pid,
            Some("vssadmin.exe delete shadows /all /quiet"),
        );
        let event = start_without_command_line(
            pid,
            "vssadmin.exe",
            r"C:\Windows\System32\vssadmin.exe",
            Utc::now(),
        );
        let alerts = score_start(event, Some("credential_access")).await;
        assert!(
            alerts
                .iter()
                .any(|alert| alert.rule_id == "credential_access"),
            "vssadmin delete shadows must be visible once the live command line is attached: {alerts:?}"
        );
    }

    #[tokio::test]
    async fn missing_command_line_does_not_invent_encoded_powershell() {
        let pid = 92003;
        let _reset = ResetCommandLine(pid);
        let event = start_without_command_line(
            pid,
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Utc::now() - chrono::Duration::seconds(1),
        );
        let alerts = score_start(event, None).await;
        assert!(
            alerts
                .iter()
                .all(|alert| alert.rule_id != "encoded_powershell_entropy"),
            "a failed command-line query must not fabricate encoded PowerShell: {alerts:?}"
        );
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
                sha256: None,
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
}
