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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ServerOptions;

    pub async fn serve(store: SharedBaselineStore) -> Result<()> {
        tracing::info!(pipe = IPC_PIPE_NAME, "Starting 403 Named Pipe server");
        loop {
            let server = ServerOptions::new()
                .first_pipe_instance(false)
                .create(IPC_PIPE_NAME)
                .with_context(|| format!("failed to create named pipe {IPC_PIPE_NAME}"))?;
            server
                .connect()
                .await
                .context("named pipe client connect failed")?;
            let store = Arc::clone(&store);
            tokio::spawn(async move {
                if let Err(err) = serve_connected(server, store).await {
                    tracing::warn!("IPC client session ended: {err:?}");
                }
            });
        }
    }

    async fn serve_connected(
        mut pipe: tokio::net::windows::named_pipe::NamedPipeServer,
        store: SharedBaselineStore,
    ) -> Result<()> {
        loop {
            let request: IpcRequest = match read_frame_async(&mut pipe).await {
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
            write_frame_async(&mut pipe, &response).await?;
        }
    }

    async fn write_frame_async<W, T>(writer: &mut W, value: &T) -> std::io::Result<()>
    where
        W: AsyncWriteExt + Unpin,
        T: serde::Serialize,
    {
        let mut buf = Vec::new();
        write_frame(&mut buf, value)?;
        writer.write_all(&buf).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn read_frame_async<R, T>(reader: &mut R) -> std::io::Result<T>
    where
        R: AsyncReadExt + Unpin,
        T: serde::de::DeserializeOwned,
    {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let len = u32::from_le_bytes(len_buf);
        if len == 0 || len > common::IPC_MAX_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid IPC frame length {len}"),
            ));
        }
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload).await?;
        let mut framed = Vec::with_capacity(4 + payload.len());
        framed.extend_from_slice(&len_buf);
        framed.extend_from_slice(&payload);
        read_frame(&mut framed.as_slice())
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
