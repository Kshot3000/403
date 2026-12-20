//! 403 local endpoint defense service library.
//!
//! Cross-platform process-tree tracking, SQLite baseline, guardrails, IPC
//! framing, and the bounded ETW intake bridge live here so Linux CI can test
//! them. Live `ferrisetw` / Win32 / Named Pipe collection is compiled only
//! for Windows targets.

pub mod authenticode;
pub mod baseline;
pub mod engine;
pub mod etw_collector;
pub mod guardrails;
pub mod ipc;
pub mod pipeline;
pub mod process_tree;
pub mod runtime;
pub mod scm;

pub use authenticode::{
    AuthenticodeCache, AuthenticodeCacheConfig, AuthenticodeVerdict, AuthenticodeVerifier,
    OfflineFallbackVerifier, OfflineWinTrustPolicy, SignatureInfo,
};
pub use baseline::{BaselinePruneReport, BaselineStore, WalCheckpointReport};
pub use engine::ingest_event;
pub use etw_collector::start_etw_pipeline;
pub use guardrails::{evaluate, GuardrailDecision, GuardrailObservation};
pub use ipc::{handle_request, start_ipc_server, SharedBaselineStore};
pub use pipeline::{
    block_outbound_ip, process_event, process_event_with, quarantine_file, PipelineObservation,
    PipelineOutcome,
};
pub use process_tree::{ProcessTreeGraph, SharedProcessTreeGraph};
pub use runtime::{runtime_vault_root, PlatformContainmentEngine, ServiceRuntime, SharedRuntime};
pub use scm::{
    parse_cli_args, run_event_loop, run_event_loop_with_maintenance, run_maintenance_pass,
    run_service_with_shutdown, CliMode, MaintenanceConfig, MaintenanceReport,
    RuntimeHealthSnapshot, ServiceLifecycleState, ServiceLifecycleTracker, ShutdownSignal,
    ShutdownWaiter, StopDisposition,
};
