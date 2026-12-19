//! Decode packed Microsoft-Windows-DNS-Client query UserData. Domain names
//! are trimmed and lowercased. Query type and response status stay on the
//! decoded record; the telemetry schema carries the normalized domain.
//! Layout reference:
//! https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-DNS-Client.xml

use super::{
    packed::{wide_string, FieldError, Fields},
    GUID_DNS_CLIENT,
};
use uuid::Uuid;

const PROVIDER: Uuid = match Uuid::try_parse(GUID_DNS_CLIENT) {
    Ok(id) => id,
    Err(_) => panic!("invalid DNS-Client GUID"),
};

const MAX_DOMAIN_CHARS: usize = 253;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub domain: String,
    pub query_type: u32,
    pub status: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Size,
    Truncated,
    Trailing,
    Domain,
}

impl From<FieldError> for Error {
    fn from(value: FieldError) -> Self {
        match value {
            FieldError::Size => Self::Size,
            FieldError::Truncated => Self::Truncated,
            FieldError::Trailing => Self::Trailing,
            FieldError::Text => Self::Domain,
        }
    }
}

/// Trim whitespace and trailing dots, lowercase, and reject empty, overlong
/// or control-bearing names. Never invent a domain from a malformed field.
pub fn normalize_domain(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_DOMAIN_CHARS {
        return Err(Error::Domain);
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
    {
        return Err(Error::Domain);
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub fn decode(provider: Uuid, id: u16, version: u8, data: &[u8]) -> Result<Record, Error> {
    if provider != PROVIDER || version != 0 || !matches!(id, 3006 | 3008) {
        return Err(Error::Unsupported);
    }
    let mut fields = Fields::new(data)?;
    let domain = normalize_domain(&wide_string(&mut fields)?)?;
    let query_type = fields.u32()?;
    fields.u64()?; // QueryOptions
    let status = if id == 3008 {
        let status = fields.u32()?;
        let _results = wide_string(&mut fields)?;
        Some(status)
    } else {
        let _servers = wide_string(&mut fields)?;
        fields.take(16)?; // IsNetworkQuery, NetworkQueryIndex, InterfaceIndex, IsAsyncQuery
        None
    };
    fields.finish()?;
    Ok(Record {
        domain,
        query_type,
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(data: &mut Vec<u8>, text: &str) {
        data.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }

    fn query_3006(name: &str, qtype: u32) -> Vec<u8> {
        let mut data = Vec::new();
        wide(&mut data, name);
        data.extend(qtype.to_le_bytes());
        data.extend(0u64.to_le_bytes());
        wide(&mut data, "");
        data.extend([0; 16]);
        data
    }

    fn query_3008(name: &str, qtype: u32, status: u32, results: &str) -> Vec<u8> {
        let mut data = Vec::new();
        wide(&mut data, name);
        data.extend(qtype.to_le_bytes());
        data.extend(0u64.to_le_bytes());
        data.extend(status.to_le_bytes());
        wide(&mut data, results);
        data
    }

    #[test]
    fn query_and_completion_normalize_domain_type_and_status() {
        let start = decode(PROVIDER, 3006, 0, &query_3006(" Example.TEST. ", 28)).unwrap();
        assert_eq!(start.domain, "example.test");
        assert_eq!(start.query_type, 28);
        assert_eq!(start.status, None);

        let done = decode(PROVIDER, 3008, 0, &query_3008("EXAMPLE.TEST.", 1, 9003, "")).unwrap();
        assert_eq!(done.domain, "example.test");
        assert_eq!(done.query_type, 1);
        assert_eq!(done.status, Some(9003));
    }

    #[test]
    fn malformed_domains_and_truncated_records_fail_closed() {
        let mut bytes = query_3006("example.test", 1);
        for len in 0..bytes.len() {
            assert!(decode(PROVIDER, 3006, 0, &bytes[..len]).is_err());
        }
        bytes.push(0);
        assert_eq!(
            decode(PROVIDER, 3006, 0, &bytes).err(),
            Some(Error::Trailing)
        );
        assert_eq!(
            decode(PROVIDER, 3006, 0, &query_3006("   ", 1)).err(),
            Some(Error::Domain)
        );
        assert_eq!(
            decode(PROVIDER, 3006, 0, &query_3006("bad domain.test", 1)).err(),
            Some(Error::Domain)
        );
        assert_eq!(
            decode(Uuid::nil(), 3006, 0, &query_3006("example.test", 1)).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 3007, 0, &[]).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 3006, 0, &vec![0; 65536]).err(),
            Some(Error::Size)
        );
    }
}
