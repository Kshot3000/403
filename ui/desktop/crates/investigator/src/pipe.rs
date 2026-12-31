//! The way to `403Service` on this PC.

use crate::worker::Service;
use common::{IpcRequest, IpcResponse};

pub struct Pipe;

impl Service for Pipe {
    #[cfg(windows)]
    fn ask(&self, request: &IpcRequest) -> Result<IpcResponse, String> {
        use std::io::Write;
        const ERROR_PIPE_BUSY: i32 = 231;
        let mut tries = 0;
        let mut pipe = loop {
            let opened = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(common::IPC_PIPE_NAME);
            match opened {
                Ok(pipe) => break pipe,
                Err(why) if why.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(why) => return Err(why.to_string()),
            }
        };
        common::write_frame(&mut pipe, request).map_err(|why| why.to_string())?;
        pipe.flush().map_err(|why| why.to_string())?;
        common::read_frame(&mut pipe).map_err(|why| why.to_string())
    }

    #[cfg(not(windows))]
    fn ask(&self, _: &IpcRequest) -> Result<IpcResponse, String> {
        Err("403Service only runs on Windows".into())
    }
}
