//! Windows-only live ETW session. Native callbacks copy metadata and UserData
//! into the bounded intake bridge; decoding stays on the serialized worker.

use super::bridge::{self, Producer, RawRecord, QUEUE_CAPACITY};
use super::PROVIDERS;
use crate::SharedProcessTreeGraph;
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use common::TelemetryEvent;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use ferrisetw::EventRecord;
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;
use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;

/// Dedicated real-time session name used by `403Service`.
pub const SESSION_NAME: &str = "403Service-ETW";

const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

/// Run the five-provider live collector until the telemetry receiver closes
/// or the ETW session fails. Linux builds never compile this module.
pub async fn run(
    tree: Arc<SharedProcessTreeGraph>,
    tx: mpsc::Sender<TelemetryEvent>,
) -> Result<()> {
    let (producer, worker, _stats) = bridge::channel(QUEUE_CAPACITY);
    let worker_task = tokio::spawn(async move { worker.run(&tree, &tx).await });

    let trace = match start_session(producer.clone()).context("start 403Service ETW session") {
        Ok(trace) => trace,
        Err(err) => {
            drop(producer);
            let _ = worker_task.await;
            return Err(err);
        }
    };
    drop(producer);

    // Callbacks keep producer clones alive, so the worker runs until the
    // telemetry receiver closes or decoding fails. Then stop the session.
    let report = worker_task
        .await
        .map_err(|err| anyhow!("ETW intake worker panicked: {err}"))?;
    let _ = trace.stop();
    let report = report?;
    tracing::info!(
        forwarded = report.intake.forwarded,
        dropped_full = report.intake.dropped_full,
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
        let enabled = Provider::by_guid(guid)
            .add_callback(move |record: &EventRecord, _locator: &SchemaLocator| {
                if let Some(raw) = raw_from_record(record) {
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
    // ferrisetw 1.2 keeps EventRecord::user_buffer crate-private. The packed
    // Project 403 decoders need the original UserData bytes, so the callback
    // copies them while the EVENT_RECORD is still valid. EventRecord is
    // repr(transparent) over EVENT_RECORD.
    const _: () = assert!(
        std::mem::size_of::<EventRecord>() == std::mem::size_of::<EVENT_RECORD>(),
        "ferrisetw EventRecord must stay layout-compatible with EVENT_RECORD"
    );
    unsafe {
        let raw = &*(record as *const EventRecord as *const EVENT_RECORD);
        if raw.UserData.is_null() || raw.UserDataLength == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(raw.UserData as *const u8, raw.UserDataLength as usize)
                .to_vec()
        }
    }
}
