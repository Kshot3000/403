//! Service-side IPC request handling and Windows Named Pipe transport.
//!
//! Framing is length-prefixed JSON from `common::ipc`. Live `\\.\pipe\403Ipc`
//! serving is `#[cfg(windows)]`-gated and requires a Windows 10/11 VM.

use crate::baseline::BaselineStore;
use anyhow::{Context, Result};
use chrono::Utc;
use common::{read_frame, write_frame, IpcRequest, IpcResponse, IPC_PIPE_NAME, SERVICE_NAME};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

/// Shared store handle used by the IPC dispatcher.
pub type SharedBaselineStore = Arc<Mutex<BaselineStore>>;

/// Dispatches one request against the baseline store.
pub fn handle_request(store: &BaselineStore, request: IpcRequest) -> IpcResponse {
    match request {
        IpcRequest::Ping => IpcResponse::Pong {
            service_name: SERVICE_NAME.to_string(),
        },
        IpcRequest::GetStatus => match status_response(store) {
            Ok(response) => response,
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::ListAlerts { limit } => match store.list_alerts(limit.max(1)) {
            Ok(alerts) => IpcResponse::Alerts { alerts },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::ListQuarantine => match store.list_quarantine() {
            Ok(entries) => IpcResponse::Quarantine { entries },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
    }
}

fn status_response(store: &BaselineStore) -> Result<IpcResponse> {
    let now = Utc::now();
    Ok(IpcResponse::Status {
        service_name: SERVICE_NAME.to_string(),
        learning_mode: store.is_learning_mode(now)?,
        learning_remaining_secs: store.learning_remaining_secs(now)?,
        alert_count: store.alert_count()?,
    })
}

/// Reads one request frame, handles it, and writes one response frame.
pub fn serve_one<S: Read + Write>(stream: &mut S, store: &BaselineStore) -> Result<()> {
    let request: IpcRequest = read_frame(stream).context("failed to read IPC request")?;
    let response = handle_request(store, request);
    write_frame(stream, &response).context("failed to write IPC response")?;
    Ok(())
}

/// Serves framed requests from a shared store until the stream ends.
pub fn serve_stream<S: Read + Write>(stream: &mut S, store: &SharedBaselineStore) -> Result<()> {
    loop {
        let request: IpcRequest = match read_frame(stream) {
            Ok(request) => request,
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err).context("failed to read IPC request"),
        };
        let response = {
            let guard = store
                .lock()
                .map_err(|_| anyhow::anyhow!("baseline store lock poisoned"))?;
            handle_request(&guard, request)
        };
        write_frame(stream, &response).context("failed to write IPC response")?;
    }
}

/// Starts the Windows Named Pipe server on [`IPC_PIPE_NAME`].
///
/// Requires a Windows 10/11 VM. Linux builds compile a stub that returns an error
/// if called.
pub async fn start_ipc_server(store: SharedBaselineStore) -> Result<()> {
    #[cfg(windows)]
    {
        windows_pipe::serve(store).await
    }
    #[cfg(not(windows))]
    {
        let _ = store;
        tracing::info!(
            pipe = IPC_PIPE_NAME,
            "Named pipe transport is Windows-only; IPC framing remains available for local tests"
        );
        Ok(())
    }
}

#[cfg(windows)]
mod windows_pipe {
    use super::*;
    use super::timed_frames::{read_timed, write_timed};
    use std::time::Duration;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio::sync::Semaphore;

    const MAX_SESSIONS: usize = 8;
    const FRAME_DEADLINE: Duration = Duration::from_secs(5);

    fn listener(first_instance: bool) -> Result<NamedPipeServer> {
        ServerOptions::new()
            .reject_remote_clients(true)
            .first_pipe_instance(first_instance)
            .max_instances(MAX_SESSIONS + 1)
            .create(IPC_PIPE_NAME)
            .with_context(|| format!("failed to create named pipe {IPC_PIPE_NAME}"))
    }

    pub async fn serve(store: SharedBaselineStore) -> Result<()> {
        let mut waiting = listener(true)?;
        let slots = Arc::new(Semaphore::new(MAX_SESSIONS));
        tracing::info!(pipe = IPC_PIPE_NAME, "Starting local 403 Named Pipe server");
        loop {
            let permit = Arc::clone(&slots).acquire_owned().await?;
            waiting
                .connect()
                .await
                .context("named pipe client connect failed")?;
            // Create the replacement before giving away the connected handle,
            // so the first-instance reservation is never deliberately dropped.
            let connected = std::mem::replace(&mut waiting, listener(false)?);
            let store = Arc::clone(&store);
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = serve_connected(connected, store).await {
                    tracing::debug!("IPC client session ended: {err:?}");
                }
            });
        }
    }

    async fn serve_connected(mut pipe: NamedPipeServer, store: SharedBaselineStore) -> Result<()> {
        loop {
            let request: IpcRequest = match read_timed(&mut pipe, FRAME_DEADLINE).await {
                Ok(request) => request,
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(err) => return Err(err).context("failed to read named pipe request"),
            };
            let response = {
                let guard = store
                    .lock()
                    .map_err(|_| anyhow::anyhow!("baseline store lock poisoned"))?;
                handle_request(&guard, request)
            };
            write_timed(&mut pipe, &response, FRAME_DEADLINE).await?;
        }
    }
}

#[cfg(any(windows, test))]
mod timed_frames {
    use super::{read_frame, write_frame};
    use serde::{de::DeserializeOwned, Serialize};
    use std::{io, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    pub(super) async fn write_timed<W: AsyncWriteExt + Unpin, T: Serialize>(
        writer: &mut W,
        value: &T,
        deadline: Duration,
    ) -> io::Result<()> {
        let mut buf = Vec::new();
        write_frame(&mut buf, value)?;
        timeout(deadline, async {
            writer.write_all(&buf).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC response deadline exceeded"))?
    }

    pub(super) async fn read_timed<R: AsyncReadExt + Unpin, T: DeserializeOwned>(
        reader: &mut R,
        deadline: Duration,
    ) -> io::Result<T> {
        timeout(deadline, async {
            let mut header = [0u8; 4];
            reader.read_exact(&mut header).await?;
            let len = u32::from_le_bytes(header);
            if len == 0 || len > common::IPC_MAX_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid IPC frame length",
                ));
            }
            let mut frame = vec![0; 4 + len as usize];
            frame[..4].copy_from_slice(&header);
            reader.read_exact(&mut frame[4..]).await?;
            read_frame(&mut frame.as_slice())
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC request deadline exceeded"))?
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use common::IpcRequest;

        #[tokio::test]
        async fn idle_read_has_a_deadline() {
            let (mut reader, _open_peer) = tokio::io::duplex(64);
            let err = read_timed::<_, IpcRequest>(&mut reader, Duration::from_millis(25))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }

        #[tokio::test]
        async fn write_waiting_for_a_reader_has_a_deadline() {
            let (mut writer, _open_peer) = tokio::io::duplex(1);
            let err = write_timed(&mut writer, &IpcRequest::GetStatus, Duration::from_millis(25))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }

        #[tokio::test]
        async fn get_status_stream_roundtrip() {
            let (mut writer, mut reader) = tokio::io::duplex(64);
            let deadline = Duration::from_secs(1);
            let (sent, received) = tokio::join!(
                write_timed(&mut writer, &IpcRequest::GetStatus, deadline),
                read_timed::<_, IpcRequest>(&mut reader, deadline),
            );
            sent.unwrap();
            assert_eq!(received.unwrap(), IpcRequest::GetStatus);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::{BaselineStore, NewAlert};
    use common::{ContainmentAction, IpcRequest, IpcResponse};
    use std::io::Cursor;

    fn store_with_learning() -> BaselineStore {
        let store = BaselineStore::open_in_memory().unwrap();
        store.ensure_learning_mode_started(Utc::now()).unwrap();
        store
    }

    #[test]
    fn ping_roundtrip_over_memory_stream() {
        let store = store_with_learning();
        let mut request_bytes = Vec::new();
        write_frame(&mut request_bytes, &IpcRequest::Ping).unwrap();
        let mut duplex = Duplex::new(request_bytes);
        serve_one(&mut duplex, &store).unwrap();
        let response: IpcResponse = read_frame(&mut Cursor::new(duplex.output)).unwrap();
        assert_eq!(
            response,
            IpcResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            }
        );
    }

    #[test]
    fn list_alerts_returns_inserted_rows() {
        let store = store_with_learning();
        store
            .insert_alert(NewAlert {
                event_id: "550e8400-e29b-41d4-a716-446655440000",
                timestamp: Utc::now(),
                rule_id: "encoded_powershell_entropy",
                severity: "high",
                pid: Some(99),
                image_name: Some("powershell.exe"),
                summary: "encoded command",
                action_taken: ContainmentAction::LogOnly,
                learning_mode: true,
                fast_path_override: false,
            })
            .unwrap();
        let response = handle_request(&store, IpcRequest::ListAlerts { limit: 5 });
        match response {
            IpcResponse::Alerts { alerts } => {
                assert_eq!(alerts.len(), 1);
                assert_eq!(alerts[0].rule_id, "encoded_powershell_entropy");
            }
            other => panic!("unexpected response {other:?}"),
        }
    }

    #[test]
    fn get_status_reports_learning_mode() {
        let store = store_with_learning();
        match handle_request(&store, IpcRequest::GetStatus) {
            IpcResponse::Status {
                service_name,
                learning_mode,
                learning_remaining_secs,
                alert_count,
            } => {
                assert_eq!(service_name, SERVICE_NAME);
                assert!(learning_mode);
                assert!(learning_remaining_secs > 0);
                assert_eq!(alert_count, 0);
            }
            other => panic!("unexpected response {other:?}"),
        }
    }

    /// In-memory duplex: reads consume `input`, writes append to `output`.
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Duplex {
        fn new(input: Vec<u8>) -> Self {
            Self {
                input: Cursor::new(input),
                output: Vec::new(),
            }
        }
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.output.flush()
        }
    }
}
