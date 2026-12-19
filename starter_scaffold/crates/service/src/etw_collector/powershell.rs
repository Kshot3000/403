//! Decode packed Microsoft-Windows-PowerShell Script Block Logging (4104)
//! and invocation records (4103). Script text is bounded before retention.
//! Layout reference:
//! https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-PowerShell.xml

use super::{
    packed::{wide_string_limited, FieldError, Fields},
    GUID_POWERSHELL,
};
use crate::guardrails::has_encoded_command_flag;
use common::shannon_entropy;
use uuid::Uuid;

const PROVIDER: Uuid = match Uuid::try_parse(GUID_POWERSHELL) {
    Ok(id) => id,
    Err(_) => panic!("invalid PowerShell GUID"),
};

/// Schema `script_snippet_truncated` maxLength.
pub const MAX_SNIPPET_CHARS: usize = 2048;
/// Entropy and encoded-flag scan window. Extra script text is dropped.
pub const MAX_SCRIPT_CHARS: usize = 8192;
/// Hard cap on decoded UTF-16 units so a huge 4104 cannot exhaust RAM.
pub const MAX_SCRIPT_UNITS: usize = 16_384;

#[derive(Clone, Debug, PartialEq)]
pub enum Record {
    ScriptBlock {
        message_number: i32,
        message_total: i32,
        snippet: String,
        path: Option<String>,
        encoded_command: bool,
        entropy: f32,
        obfuscation_score: f32,
    },
    Invocation {
        host_application: Option<String>,
        snippet: String,
        encoded_command: bool,
        entropy: f32,
        obfuscation_score: f32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Size,
    Truncated,
    Trailing,
    Script,
    Range,
}

impl From<FieldError> for Error {
    fn from(value: FieldError) -> Self {
        match value {
            FieldError::Size => Self::Size,
            FieldError::Truncated => Self::Truncated,
            FieldError::Trailing => Self::Trailing,
            FieldError::Text => Self::Script,
        }
    }
}

fn bound_script(text: String) -> String {
    text.chars().take(MAX_SCRIPT_CHARS).collect()
}

fn snippet(text: &str) -> String {
    text.chars().take(MAX_SNIPPET_CHARS).collect()
}

fn score(text: &str) -> (bool, f32, f32) {
    let encoded = has_encoded_command_flag(text);
    let entropy = shannon_entropy(text.as_bytes());
    let obfuscation = (entropy / 8.0).clamp(0.0, 1.0);
    (encoded, entropy, obfuscation)
}

fn host_application(context: &str) -> Option<String> {
    for line in context.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("Host Application")
            .or_else(|| trimmed.strip_prefix("HostApplication"))
        else {
            continue;
        };
        let value = rest.trim_start_matches([' ', '=', '\t']).trim();
        if !value.is_empty() {
            return Some(value.chars().take(MAX_SCRIPT_CHARS).collect());
        }
    }
    None
}

fn script_block(fields: &mut Fields<'_>) -> Result<Record, Error> {
    let message_number = fields.i32()?;
    let message_total = fields.i32()?;
    if message_number <= 0 || message_total <= 0 || message_number > message_total {
        return Err(Error::Range);
    }
    let raw = wide_string_limited(fields, MAX_SCRIPT_UNITS)?;
    let text = bound_script(raw);
    let _id = wide_string_limited(fields, MAX_SCRIPT_UNITS)?;
    let path = wide_string_limited(fields, super::packed::MAX_WIDE_UNITS)?;
    fields.finish()?;
    let (encoded_command, entropy, obfuscation_score) = score(&text);
    Ok(Record::ScriptBlock {
        message_number,
        message_total,
        snippet: snippet(&text),
        path: (!path.is_empty()).then_some(path),
        encoded_command,
        entropy,
        obfuscation_score,
    })
}

fn invocation(fields: &mut Fields<'_>) -> Result<Record, Error> {
    let context = bound_script(wide_string_limited(fields, MAX_SCRIPT_UNITS)?);
    let _user = wide_string_limited(fields, MAX_SCRIPT_UNITS)?;
    let payload = bound_script(wide_string_limited(fields, MAX_SCRIPT_UNITS)?);
    fields.finish()?;
    let host = host_application(&context);
    let scan = host.as_deref().unwrap_or(payload.as_str());
    let (encoded_command, entropy, obfuscation_score) = score(scan);
    Ok(Record::Invocation {
        host_application: host,
        snippet: snippet(if payload.is_empty() {
            &context
        } else {
            &payload
        }),
        encoded_command,
        entropy,
        obfuscation_score,
    })
}

pub fn decode(provider: Uuid, id: u16, version: u8, data: &[u8]) -> Result<Record, Error> {
    if provider != PROVIDER || version != 1 {
        return Err(Error::Unsupported);
    }
    let mut fields = Fields::new(data)?;
    match id {
        4104 => script_block(&mut fields),
        4103 => invocation(&mut fields),
        _ => Err(Error::Unsupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guardrails::ENCODED_PS_ENTROPY_THRESHOLD;

    fn wide(data: &mut Vec<u8>, text: &str) {
        data.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }

    fn script(text: &str, number: i32, total: i32) -> Vec<u8> {
        let mut data = number.to_le_bytes().to_vec();
        data.extend(total.to_le_bytes());
        wide(&mut data, text);
        wide(&mut data, "11111111-1111-1111-1111-111111111111");
        wide(&mut data, "");
        data
    }

    fn invocation_payload(host: &str, payload: &str) -> Vec<u8> {
        let mut data = Vec::new();
        wide(
            &mut data,
            &format!("Host Name = ConsoleHost\nHost Application = {host}\n"),
        );
        wide(&mut data, "");
        wide(&mut data, payload);
        data
    }

    const HIGH_ENC: &str = "powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AZQB4AGEAbQBwAGwAZQAuAHQAZQBzAHQALwBhACcAKQA=";

    #[test]
    fn script_block_and_invocation_detect_encoded_command() {
        let Record::ScriptBlock {
            snippet,
            encoded_command,
            entropy,
            obfuscation_score,
            ..
        } = decode(PROVIDER, 4104, 1, &script(HIGH_ENC, 1, 1)).unwrap()
        else {
            panic!()
        };
        assert!(encoded_command);
        assert!(entropy > ENCODED_PS_ENTROPY_THRESHOLD);
        assert!((0.0..=1.0).contains(&obfuscation_score));
        assert!(snippet.contains("-enc"));

        let Record::Invocation {
            host_application,
            encoded_command,
            entropy,
            ..
        } = decode(
            PROVIDER,
            4103,
            1,
            &invocation_payload(HIGH_ENC, "CommandInvocation(Out-Default)"),
        )
        .unwrap()
        else {
            panic!()
        };
        assert_eq!(host_application.as_deref(), Some(HIGH_ENC));
        assert!(encoded_command);
        assert!(entropy > ENCODED_PS_ENTROPY_THRESHOLD);
    }

    #[test]
    fn low_entropy_plain_script_is_not_flagged() {
        let Record::ScriptBlock {
            encoded_command,
            entropy,
            ..
        } = decode(PROVIDER, 4104, 1, &script("Get-Process", 1, 1)).unwrap()
        else {
            panic!()
        };
        assert!(!encoded_command);
        assert!(entropy < ENCODED_PS_ENTROPY_THRESHOLD);
    }

    #[test]
    fn oversized_script_is_bounded_and_malformed_records_fail_closed() {
        let huge = "A".repeat(MAX_SNIPPET_CHARS + 80);
        let Record::ScriptBlock { snippet, .. } =
            decode(PROVIDER, 4104, 1, &script(&huge, 1, 1)).unwrap()
        else {
            panic!()
        };
        assert_eq!(snippet.chars().count(), MAX_SNIPPET_CHARS);

        let mut bytes = script("Get-Process", 1, 1);
        for len in 0..bytes.len() {
            assert!(decode(PROVIDER, 4104, 1, &bytes[..len]).is_err());
        }
        bytes.push(0);
        assert_eq!(
            decode(PROVIDER, 4104, 1, &bytes).err(),
            Some(Error::Trailing)
        );
        assert_eq!(
            decode(PROVIDER, 4104, 1, &script("Get-Process", 2, 1)).err(),
            Some(Error::Range)
        );
        assert_eq!(
            decode(Uuid::nil(), 4104, 1, &script("Get-Process", 1, 1)).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 4105, 1, &[]).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 4104, 1, &vec![0; 65536]).err(),
            Some(Error::Size)
        );
    }
}
