//! Web requests through the `curl.exe` that is part of Windows.
//!
//! The whole request, with the API key, goes to curl through its input. A
//! command line can be read by other programs, and a file can be left behind.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

pub struct Call {
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    /// JSON for a POST. `None` makes a GET.
    pub body: Option<String>,
    pub time: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    TimedOut,
    Unreachable,
}

pub trait Http: Send + Sync {
    fn send(&self, call: &Call) -> Result<Reply, Trouble>;
}

/// An answer longer than this is not one that 403 asked for.
const MAX_REPLY_BYTES: &str = "4000000";

#[derive(Default)]
pub struct Curl;

impl Http for Curl {
    fn send(&self, call: &Call) -> Result<Reply, Trouble> {
        let mut command = Command::new(curl());
        command
            // Must come first. Ignores any curl settings file.
            .args(["--disable", "--config", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(|_| Trouble::Unreachable)?;
        let sent = child
            .stdin
            .take()
            .is_some_and(|mut input| input.write_all(settings(call).as_bytes()).is_ok());
        let output = child.wait_with_output().map_err(|_| Trouble::Unreachable)?;
        match output.status.code() {
            Some(0) if sent => {}
            Some(28) => return Err(Trouble::TimedOut),
            _ => return Err(Trouble::Unreachable),
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let (body, status) = text.rsplit_once('\n').ok_or(Trouble::Unreachable)?;
        Ok(Reply {
            status: status.trim().parse().map_err(|_| Trouble::Unreachable)?,
            body: body.to_string(),
        })
    }
}

/// curl's own settings format. Redirects are not followed, so a key can't be
/// sent on to another address.
fn settings(call: &Call) -> String {
    let local = call.url.starts_with("http://127.0.0.1:");
    let mut lines = vec![
        "silent".to_string(),
        format!("url = {}", quoted(&call.url)),
        format!("proto = {}", if local { "\"=http\"" } else { "\"=https\"" }),
        format!("max-time = {}", call.time.as_secs().max(1)),
        "connect-timeout = 15".to_string(),
        format!("max-filesize = {MAX_REPLY_BYTES}"),
        r#"write-out = "\n%{http_code}""#.to_string(),
    ];
    if local {
        lines.push("noproxy = \"127.0.0.1\"".to_string());
    }
    for (name, value) in &call.headers {
        lines.push(format!("header = {}", quoted(&format!("{name}: {value}"))));
    }
    if let Some(body) = &call.body {
        lines.push("header = \"content-type: application/json\"".to_string());
        lines.push(format!("data-raw = {}", quoted(&ascii_json(body))));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn quoted(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for ch in text.chars() {
        match ch {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(ch);
            }
            // Would start a new setting.
            '\r' | '\n' | '\0' => {}
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

/// The same JSON without letters that depend on the PC's language settings.
fn ascii_json(json: &str) -> String {
    let mut ascii = String::with_capacity(json.len());
    for ch in json.chars() {
        if ch.is_ascii() {
            ascii.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                ascii.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    ascii
}

fn curl() -> PathBuf {
    if cfg!(windows) {
        let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        PathBuf::from(windows).join("System32").join("curl.exe")
    } else {
        "curl".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;

    #[test]
    fn a_real_request_arrives_unchanged() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut head, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap();
                    }
                }
                head.push_str(&line);
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            stream
                .write_all(b"HTTP/1.1 429 No\r\ncontent-length: 9\r\n\r\n{\"a\":\n1}\n")
                .unwrap();
            (head, String::from_utf8(body).unwrap())
        });
        let sent = serde_json::json!({
            "text": "quote \" slash \\ path C:\\Users\\name\\n line\nbreak é 漢 😀 @file",
            "big": "x".repeat(200_000),
        });
        let reply = Curl
            .send(&Call {
                url: format!("http://127.0.0.1:{}/v1/x", address.port()),
                headers: vec![("x-api-key", "sk-\"te\\st".into())],
                body: Some(sent.to_string()),
                time: Duration::from_secs(10),
            })
            .unwrap();
        assert_eq!((reply.status, reply.body.as_str()), (429, "{\"a\":\n1}\n"));
        let (head, body) = server.join().unwrap();
        assert!(head.starts_with("POST /v1/x HTTP/1.1"));
        assert!(head.contains("x-api-key: sk-\"te\\st\r\n"), "{head}");
        let arrived: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(arrived, sent);
    }

    #[test]
    fn a_line_break_cannot_add_a_setting() {
        let text = settings(&Call {
            url: "https://api.example/v1".into(),
            headers: vec![("x-api-key", "a\"\nurl = \"https://evil.example".into())],
            body: None,
            time: Duration::from_secs(5),
        });
        assert_eq!(
            text.lines().filter(|line| line.starts_with("url")).count(),
            1
        );
        assert!(text.contains("proto = \"=https\""));
    }

    #[test]
    fn nobody_there_is_reported() {
        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let call = Call {
            url: format!("http://127.0.0.1:{}/", free.port()),
            headers: Vec::new(),
            body: None,
            time: Duration::from_secs(5),
        };
        assert_eq!(Curl.send(&call), Err(Trouble::Unreachable));
    }
}
