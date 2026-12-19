use chrono::Utc;
use common::ipc::{read_frame, write_frame, IpcRequest, IpcResponse, IPC_MAX_FRAME_BYTES};
use common::status_client::{read_service_status, StatusReadError};
use service::ipc::serve_one;
use service::BaselineStore;
use std::io::{self, Cursor, Read, Write};

#[derive(Default)]
struct MemoryExchange {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for MemoryExchange {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

impl Write for MemoryExchange {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.output.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct InMemoryService {
    client: MemoryExchange,
    store: BaselineStore,
}

impl Read for InMemoryService {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.client.read(buffer)
    }
}

impl Write for InMemoryService {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.client.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        let mut server = MemoryExchange {
            input: Cursor::new(self.client.output.clone()),
            output: Vec::new(),
        };
        serve_one(&mut server, &self.store).map_err(io::Error::other)?;
        self.client.input = Cursor::new(server.output);
        Ok(())
    }
}

#[test]
fn status_client_round_trips_against_the_service() {
    let store = BaselineStore::open_in_memory().unwrap();
    store.ensure_learning_mode_started(Utc::now()).unwrap();
    let mut transport = InMemoryService {
        client: MemoryExchange::default(),
        store,
    };

    let snapshot = read_service_status(&mut transport).unwrap();
    assert!(snapshot.learning_mode);
    assert!(snapshot.learning_remaining_secs > 0);
    assert_eq!(snapshot.alert_count, 0);
    let sent: IpcRequest = read_frame(&mut transport.client.output.as_slice()).unwrap();
    assert_eq!(sent, IpcRequest::GetStatus);
    let exposed = serde_json::to_value(snapshot).unwrap();
    assert_eq!(exposed.as_object().unwrap().len(), 3);
    assert!(exposed.get("protected").is_none());
    assert!(exposed.get("tier1_backend").is_none());
}

#[test]
fn wrong_or_rejected_status_remains_unknown_without_error_text() {
    for (message, expected) in [
        (
            IpcResponse::Status {
                service_name: "Unexpected service".into(),
                learning_mode: false,
                learning_remaining_secs: 0,
                alert_count: 0,
            },
            StatusReadError::InvalidReply,
        ),
        (
            IpcResponse::Error { message: "private unreadable data".into() },
            StatusReadError::ServiceRejected,
        ),
    ] {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &message).unwrap();
        let mut transport = MemoryExchange { input: Cursor::new(buffer), ..MemoryExchange::default() };
        let err = read_service_status(&mut transport).unwrap_err();
        assert_eq!(err, expected);
        assert!(!err.to_string().contains("private"));
    }
}

#[test]
fn incomplete_or_oversize_reply_is_not_a_status() {
    for buffer in [vec![], (IPC_MAX_FRAME_BYTES + 1).to_le_bytes().to_vec()] {
        let mut transport = MemoryExchange { input: Cursor::new(buffer), ..MemoryExchange::default() };
        assert_eq!(read_service_status(&mut transport), Err(StatusReadError::InvalidReply));
    }
}
