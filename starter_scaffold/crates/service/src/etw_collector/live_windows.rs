//! Windows-only live ETW session. Native callbacks copy metadata and UserData
//! into the bounded intake bridge; decoding stays on the serialized worker.

use super::bridge::{self, Producer, RawRecord, LIFECYCLE_CAPACITY, QUEUE_CAPACITY};
use super::kernel_file;
use super::session::{Loss, LossTracker};
use super::{GUID_KERNEL_FILE, PROVIDERS};
use crate::SharedProcessTreeGraph;
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use common::TelemetryEvent;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use ferrisetw::EventRecord;
use std::mem::{align_of, offset_of, size_of};
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;
use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD as FerrisEventRecord;
use windows_sys::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_RECORD as SysEventRecord, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
};

/// Dedicated real-time session name used by `403Service`.
pub const SESSION_NAME: &str = "403Service-ETW";

const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;
const LOSS_QUERY_BYTES: usize = 1024;
/// One live session per `run` call; restarts get a fresh tracker.
const LIVE_GENERATION: u64 = 1;

/// ferrisetw 1.2 wraps the `windows` 0.57 `EVENT_RECORD` in a
/// `#[repr(transparent)]` newtype. UserData is read through that type, not a
/// foreign `windows-sys` layout. Size equality alone is not treated as proof.
const _: () = {
    assert!(size_of::<EventRecord>() == size_of::<FerrisEventRecord>());
    assert!(align_of::<EventRecord>() == align_of::<FerrisEventRecord>());
    assert!(offset_of!(FerrisEventRecord, UserData) == offset_of!(SysEventRecord, UserData));
    assert!(
        offset_of!(FerrisEventRecord, UserDataLength) == offset_of!(SysEventRecord, UserDataLength)
    );
};

/// Run the five-provider live collector until the telemetry receiver closes
/// or the ETW session fails. Linux builds never compile this module.
pub async fn run(
    tree: Arc<SharedProcessTreeGraph>,
    tx: mpsc::Sender<TelemetryEvent>,
) -> Result<()> {
    let (producer, worker, _stats) = bridge::channel_with(QUEUE_CAPACITY, LIFECYCLE_CAPACITY);
    let output = tx.clone();
    let mut worker_task = tokio::spawn(async move { worker.run(&tree, &tx).await });

    let trace = match start_session(producer.clone()).context("start 403Service ETW session") {
        Ok(trace) => trace,
        Err(err) => {
            drop(producer);
            let _ = worker_task.await;
            return Err(err);
        }
    };
    drop(producer);
    // Feed every loss sample through the shared reconciler (the same rules
    // the Kernel-Process session accounting uses), not just the log: the
    // final verdict below distinguishes a proven-clean session from loss,
    // a failed query, or a counter discontinuity.
    let mut loss_tracker = LossTracker::new(LIVE_GENERATION);
    let initial_sample = query_session_loss();
    loss_tracker.sample(LIVE_GENERATION, initial_sample);
    log_session_loss(initial_sample);

    // `start_and_process` runs ProcessTrace on a background thread. Callbacks
    // keep Producer clones alive, so the worker cannot drain until the trace
    // stops. Watch the telemetry receiver and stop the session first. Each
    // branch captures its final sample before stopping the trace and hands
    // it to the reconciler after the select.
    let (report, final_sample) = tokio::select! {
        result = &mut worker_task => {
            let sample = query_session_loss();
            let _ = trace.stop();
            (
                result.map_err(|err| anyhow!("ETW intake worker panicked: {err}"))??,
                sample,
            )
        }
        _ = output.closed() => {
            let sample = query_session_loss();
            let _ = trace.stop();
            drop(output);
            (
                worker_task
                    .await
                    .map_err(|err| anyhow!("ETW intake worker panicked: {err}"))??,
                sample,
            )
        }
    };
    loss_tracker.sample(LIVE_GENERATION, final_sample);
    log_session_loss(final_sample);
    let reconciled = loss_tracker.provider().unwrap_or_default();
    if loss_tracker.is_clean() {
        tracing::info!(
            events_lost = reconciled.events,
            realtime_buffers_lost = reconciled.realtime_buffers,
            log_buffers_lost = reconciled.log_buffers,
            "ETW session loss reconciled clean"
        );
    } else {
        tracing::warn!(
            events_lost = reconciled.events,
            realtime_buffers_lost = reconciled.realtime_buffers,
            log_buffers_lost = reconciled.log_buffers,
            final_sample_present = loss_tracker.provider().is_some(),
            discontinuity = loss_tracker.discontinuity(),
            "ETW session loss not clean: provider loss or discontinuity observed"
        );
    }
    tracing::info!(
        forwarded = report.intake.forwarded,
        coalesced = report.intake.coalesced,
        dropped_full = report.intake.dropped_full,
        lifecycle_dropped_full = report.intake.lifecycle_dropped_full,
        start_hints_processed = report.intake.start_hints_processed,
        stop_hints_processed = report.intake.stop_hints_processed,
        unfinished = report.intake.unfinished,
        unknown_provider = report.dispatch.unknown_provider,
        malformed = report.dispatch.malformed,
        "ETW intake worker stopped"
    );
    Ok(())
}

fn start_session(producer: Producer) -> Result<UserTrace> {
    let mut builder = UserTrace::new().named(SESSION_NAME.to_string());
    for provider in PROVIDERS {
        let producer = producer.clone();
        let guid = provider.guid;
        let is_file = guid == GUID_KERNEL_FILE;
        let own_pid = std::process::id();
        let enabled = Provider::by_guid(guid)
            .add_callback(move |record: &EventRecord, _locator: &SchemaLocator| {
                // Skip unused file events, and the files 403 opens to measure
                // them, before they take a queue slot.
                if is_file
                    && (!kernel_file::is_tracked(record.event_id())
                        || record.process_id() == own_pid)
                {
                    return;
                }
                if let Some(raw) = raw_from_record(record) {
                    if is_file && !kernel_file::is_wanted(raw.event_id, &raw.user_data) {
                        return;
                    }
                    let _ = producer.try_submit(raw);
                }
            })
            .build();
        builder = builder.enable(enabled);
    }
    builder
        .start_and_process()
        .map_err(|err| anyhow!("ferrisetw session {SESSION_NAME} failed: {err:?}"))
}

fn raw_from_record(record: &EventRecord) -> Option<RawRecord> {
    Some(RawRecord {
        provider: guid_from_record(record),
        event_id: record.event_id(),
        version: record.version(),
        process_id: record.process_id(),
        timestamp: timestamp_from_filetime(record.raw_timestamp())?,
        user_data: copy_user_data(record),
    })
}

fn guid_from_record(record: &EventRecord) -> Uuid {
    let guid = record.provider_id();
    Uuid::from_fields(guid.data1, guid.data2, guid.data3, &guid.data4)
}

fn timestamp_from_filetime(raw: i64) -> Option<DateTime<Utc>> {
    let ticks = raw.checked_sub(FILETIME_UNIX_EPOCH)?;
    if ticks < 0 {
        return None;
    }
    DateTime::from_timestamp(ticks / 10_000_000, ((ticks % 10_000_000) * 100) as u32)
}

fn copy_user_data(record: &EventRecord) -> Vec<u8> {
    // SAFETY: ferrisetw 1.2 declares `EventRecord` as
    // `#[repr(transparent)] struct EventRecord(windows::Win32::...::EVENT_RECORD)`.
    // The compile-time asserts above lock size, alignment, and the UserData
    // field offsets against both the ferrisetw crate type and windows-sys.
    // The returned slice is valid only for this callback; the bytes are copied
    // before try_submit returns.
    unsafe {
        let raw = &*(record as *const EventRecord as *const FerrisEventRecord);
        if raw.UserData.is_null() || raw.UserDataLength == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(raw.UserData as *const u8, raw.UserDataLength as usize)
                .to_vec()
        }
    }
}

fn query_session_loss() -> Option<Loss> {
    let mut buffer = vec![0u8; size_of::<EVENT_TRACE_PROPERTIES>() + LOSS_QUERY_BYTES];
    let properties = buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*properties).Wnode.BufferSize = buffer.len() as u32;
        (*properties).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*properties).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }
    let mut name: Vec<u16> = SESSION_NAME.encode_utf16().chain([0]).collect();
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_mut_ptr(),
            properties,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if status != 0 {
        return None;
    }
    Some(Loss::from(unsafe { &*properties }))
}

fn log_session_loss(sample: Option<Loss>) {
    match sample {
        Some(loss) => tracing::info!(
            events_lost = loss.events,
            realtime_buffers_lost = loss.realtime_buffers,
            log_buffers_lost = loss.log_buffers,
            "ETW session loss sample"
        ),
        None => tracing::warn!("ETW session loss query failed"),
    }
}
