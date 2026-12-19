//! Local AI PC security service library.
//!
//! Cross-platform process-tree tracking lives here so Linux CI can test it.
//! Live ETW / Win32 collection is compiled only for Windows targets.

pub mod etw_collector;
pub mod process_tree;

pub use etw_collector::start_etw_pipeline;
pub use process_tree::{ProcessTreeGraph, SharedProcessTreeGraph};
