//! 403 local endpoint defense service library.
//!
//! Cross-platform process-tree tracking, SQLite baseline, guardrails, and IPC
//! framing live here so Linux CI can test them. Live ETW / Win32 / Named Pipe
//! collection is compiled only for Windows targets.

pub mod baseline;
pub mod engine;
pub mod etw_collector;
pub mod guardrails;
pub mod ipc;
pub mod process_tree;

pub use baseline::BaselineStore;
pub use engine::ingest_event;
pub use etw_collector::start_etw_pipeline;
pub use guardrails::{evaluate, GuardrailDecision, GuardrailObservation};
pub use ipc::{handle_request, start_ipc_server, SharedBaselineStore};
pub use process_tree::{ProcessTreeGraph, SharedProcessTreeGraph};
