//! Connects the AI guard's worker to this PC.

use crate::chat::Chat;
use investigator::{http::Curl, keys, pipe::Pipe, Parts, Worker};
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub fn worker(chat: &Chat) -> Worker {
    let profile = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    Worker::new(Parts {
        service: Box::new(Pipe),
        http: Box::new(Curl),
        helper: Box::new(chat.clone()),
        keys: keys::for_this_pc(),
        file: profile
            .unwrap_or_else(std::env::temp_dir)
            .join("403")
            .join("ai-guard.json"),
        person: std::env::var("USERNAME").ok(),
        computer: std::env::var("COMPUTERNAME").ok(),
    })
}

/// Prints the words of a command that ransomware uses, and then waits a minute.
/// It deletes nothing. 403 has to notice it, freeze it and have the AI check it.
pub const SAFE_TEST: &str = "echo vssadmin delete shadows /all /quiet & ping -n 60 127.0.0.1";

pub fn run_safe_test() -> Result<(), String> {
    if !cfg!(windows) {
        return Err("the test needs Windows".into());
    }
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut command = Command::new(PathBuf::from(windows).join("System32").join("cmd.exe"));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command
            .raw_arg(format!("/d /c \"{SAFE_TEST}\""))
            .creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn().map(|_| ()).map_err(|why| why.to_string())
}
