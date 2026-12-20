//! Decode packed Microsoft-Windows-TCPIP UserData for outbound TCP connect
//! completion, disconnect and send. Addresses are SOCKADDR_IN / SOCKADDR_IN6. Send events carry a
//! TCB only; the dispatcher resolves remote IP/port from a prior connect.
//! Layout reference:
//! https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-TCPIP.xml

use super::{
    packed::{wide_string, FieldError, Fields},
    GUID_TCPIP,
};
use common::NetworkProtocol;
use std::net::{Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

const PROVIDER: Uuid = match Uuid::try_parse(GUID_TCPIP) {
    Ok(id) => id,
    Err(_) => panic!("invalid TCPIP GUID"),
};

const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const SOCKADDR_IN_LEN: usize = 16;
const SOCKADDR_IN6_LEN: usize = 28;
const MAX_SOCKADDR: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: NetworkProtocol,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Connect {
        tcb: u64,
        pid: Option<u32>,
        endpoint: Endpoint,
    },
    Disconnect {
        tcb: u64,
        pid: u32,
        endpoint: Endpoint,
    },
    Send {
        tcb: u64,
        bytes: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Size,
    Truncated,
    Trailing,
    Address,
    Text,
}

impl From<FieldError> for Error {
    fn from(value: FieldError) -> Self {
        match value {
            FieldError::Size => Self::Size,
            FieldError::Truncated => Self::Truncated,
            FieldError::Trailing => Self::Trailing,
            FieldError::Text => Self::Text,
        }
    }
}

fn sockaddr(bytes: &[u8]) -> Result<Endpoint, Error> {
    if bytes.len() < 4 {
        return Err(Error::Address);
    }
    let family = u16::from_le_bytes(bytes[0..2].try_into().unwrap());
    // Windows SOCKADDR stores the port in network byte order.
    let port = u16::from_be_bytes(bytes[2..4].try_into().unwrap());
    match family {
        AF_INET if bytes.len() == SOCKADDR_IN_LEN => {
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Ok(Endpoint {
                remote_ip: ip.to_string(),
                remote_port: port,
                protocol: NetworkProtocol::TCP,
            })
        }
        AF_INET6 if bytes.len() == SOCKADDR_IN6_LEN => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            Ok(Endpoint {
                remote_ip: Ipv6Addr::from(octets).to_string(),
                remote_port: port,
                protocol: NetworkProtocol::TCP,
            })
        }
        _ => Err(Error::Address),
    }
}

fn address_pair(fields: &mut Fields<'_>) -> Result<Endpoint, Error> {
    let local_len = fields.u32()? as usize;
    if local_len == 0 || local_len > MAX_SOCKADDR {
        return Err(Error::Address);
    }
    sockaddr(fields.take(local_len)?)?;
    let remote_len = fields.u32()? as usize;
    if remote_len == 0 || remote_len > MAX_SOCKADDR {
        return Err(Error::Address);
    }
    sockaddr(fields.take(remote_len)?)
}

fn request_connect(fields: &mut Fields<'_>) -> Result<Record, Error> {
    let tcb = fields.pointer()?;
    let endpoint = address_pair(fields)?;
    fields.u32()?; // NewState
    fields.u32()?; // RexmitCount
    fields.finish()?;
    Ok(Record::Connect {
        tcb,
        pid: None,
        endpoint,
    })
}

fn completion(fields: &mut Fields<'_>, id: u16, version: u8) -> Result<Record, Error> {
    let endpoint = address_pair(fields)?;
    let status = fields.u32()?;
    let pid = fields.u32()?;
    fields.u32()?; // Compartment
    let tcb = fields.pointer()?;
    if version >= 1 {
        fields.u64()?; // ProcessStartKey / ProcessSequenceNumber
    }
    fields.finish()?;
    // TcpConnectTcbComplete and TcpDisconnectTcbComplete share the
    // same packed layouts. Never treat an unsuccessful completion as success.
    if status != 0 || tcb == 0 || pid == 0 {
        return Err(Error::Unsupported);
    }
    if id == 1043 {
        return Ok(Record::Disconnect { tcb, pid, endpoint });
    }
    Ok(Record::Connect {
        tcb,
        pid: Some(pid),
        endpoint,
    })
}

fn data_send(fields: &mut Fields<'_>) -> Result<Record, Error> {
    let tcb = fields.pointer()?;
    fields.take(12)?; // Cwnd, SSThresh, RttSample
    let bytes = fields.u32()?;
    fields.take(32)?; // remaining counters
    fields.finish()?;
    Ok(Record::Send { tcb, bytes })
}

fn posted_send(fields: &mut Fields<'_>) -> Result<Record, Error> {
    let tcb = fields.pointer()?;
    let _injected = wide_string(fields)?;
    let bytes = fields.u32()?;
    fields.u32()?; // SndNxt
    fields.finish()?;
    Ok(Record::Send { tcb, bytes })
}

pub fn decode(provider: Uuid, id: u16, version: u8, data: &[u8]) -> Result<Record, Error> {
    if provider != PROVIDER {
        return Err(Error::Unsupported);
    }
    let mut fields = Fields::new(data)?;
    match (id, version) {
        (1002, 0) => request_connect(&mut fields),
        (1033 | 1043, 0 | 1) => completion(&mut fields, id, version),
        (1073, 0) => data_send(&mut fields),
        (1159, 0) => posted_send(&mut fields),
        _ => Err(Error::Unsupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut addr = vec![0u8; 16];
        addr[0..2].copy_from_slice(&AF_INET.to_le_bytes());
        addr[2..4].copy_from_slice(&port.to_be_bytes());
        addr[4..8].copy_from_slice(&ip);
        addr
    }

    fn ipv6(ip: [u8; 16], port: u16) -> Vec<u8> {
        let mut addr = vec![0u8; 28];
        addr[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
        addr[2..4].copy_from_slice(&port.to_be_bytes());
        addr[8..24].copy_from_slice(&ip);
        addr
    }

    fn with_addrs(prefix: &[u8], local: &[u8], remote: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut data = prefix.to_vec();
        data.extend((local.len() as u32).to_le_bytes());
        data.extend(local);
        data.extend((remote.len() as u32).to_le_bytes());
        data.extend(remote);
        data.extend(suffix);
        data
    }

    fn connect_v0(remote: &[u8]) -> Vec<u8> {
        let local = if remote.len() == 16 {
            ipv4([10, 0, 0, 2], 50000)
        } else {
            ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 50000)
        };
        let mut data = with_addrs(&0xAAu64.to_le_bytes(), &local, remote, &[]);
        data.extend([0; 8]);
        data
    }

    fn complete(version: u8, remote: &[u8], pid: u32) -> Vec<u8> {
        let local = if remote.len() == 16 {
            ipv4([10, 0, 0, 2], 50000)
        } else {
            ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 50000)
        };
        let mut suffix = Vec::new();
        suffix.extend(0u32.to_le_bytes());
        suffix.extend(pid.to_le_bytes());
        suffix.extend(0u32.to_le_bytes());
        suffix.extend(0xBBu64.to_le_bytes());
        if version >= 1 {
            suffix.extend(9u64.to_le_bytes());
        }
        with_addrs(&[], &local, remote, &suffix)
    }

    fn send_1073() -> Vec<u8> {
        let mut data = 0xAAu64.to_le_bytes().to_vec();
        data.extend([0; 12]);
        data.extend(1303u32.to_le_bytes());
        data.extend([0; 32]);
        data
    }

    fn send_1159() -> Vec<u8> {
        let mut data = 0xAAu64.to_le_bytes().to_vec();
        data.extend(
            "posted"
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes),
        );
        data.extend(1303u32.to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data
    }

    #[test]
    fn ipv4_and_ipv6_connects_keep_remote_endpoint() {
        let v4 = ipv4([203, 0, 113, 10], 443);
        let Record::Connect { tcb, endpoint, pid } =
            decode(PROVIDER, 1002, 0, &connect_v0(&v4)).unwrap()
        else {
            panic!()
        };
        assert_eq!(tcb, 0xAA);
        assert_eq!(pid, None);
        assert_eq!(endpoint.remote_ip, "203.0.113.10");
        assert_eq!(endpoint.remote_port, 443);
        assert_eq!(endpoint.protocol, NetworkProtocol::TCP);

        let v6 = ipv6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            8443,
        );
        let Record::Connect { endpoint, pid, tcb } =
            decode(PROVIDER, 1033, 1, &complete(1, &v6, 4242)).unwrap()
        else {
            panic!()
        };
        assert_eq!(tcb, 0xBB);
        assert_eq!(pid, Some(4242));
        assert_eq!(endpoint.remote_ip, "2001:db8::1");
        assert_eq!(endpoint.remote_port, 8443);
    }

    #[test]
    fn disconnect_completions_are_exact_and_require_success() {
        let remote = ipv4([203, 0, 113, 5], 443);
        for version in [0, 1] {
            let mut bytes = complete(version, &remote, 7);
            assert!(matches!(
                decode(PROVIDER, 1043, version, &bytes),
                Ok(Record::Disconnect {
                    tcb: 0xbb,
                    pid: 7,
                    ..
                })
            ));
            for end in 0..bytes.len() {
                assert!(decode(PROVIDER, 1043, version, &bytes[..end]).is_err());
            }
            bytes.push(0);
            assert_eq!(
                decode(PROVIDER, 1043, version, &bytes),
                Err(Error::Trailing)
            );
            bytes.pop();
            bytes[40] = 1; // Status follows two length-prefixed IPv4 addresses.
            for id in [1033, 1043] {
                assert_eq!(
                    decode(PROVIDER, id, version, &bytes),
                    Err(Error::Unsupported)
                );
            }
        }
        assert_eq!(decode(PROVIDER, 1043, 2, &[]), Err(Error::Unsupported));
    }

    #[test]
    fn send_events_keep_tcb_and_byte_count() {
        assert_eq!(
            decode(PROVIDER, 1073, 0, &send_1073()).unwrap(),
            Record::Send {
                tcb: 0xAA,
                bytes: 1303
            }
        );
        assert_eq!(
            decode(PROVIDER, 1159, 0, &send_1159()).unwrap(),
            Record::Send {
                tcb: 0xAA,
                bytes: 1303
            }
        );
    }

    #[test]
    fn malformed_addresses_and_truncated_records_fail_closed() {
        let v4 = ipv4([203, 0, 113, 10], 443);
        let mut bytes = connect_v0(&v4);
        for len in 0..bytes.len() {
            assert!(decode(PROVIDER, 1002, 0, &bytes[..len]).is_err());
        }
        bytes.push(0);
        assert_eq!(
            decode(PROVIDER, 1002, 0, &bytes).err(),
            Some(Error::Trailing)
        );
        let mut bad = connect_v0(&v4);
        // Remote family sits after Tcb + local length + local sockaddr + remote length.
        let remote_family = 8 + 4 + 16 + 4;
        bad[remote_family] = 99;
        assert_eq!(decode(PROVIDER, 1002, 0, &bad).err(), Some(Error::Address));
        assert_eq!(
            decode(Uuid::nil(), 1002, 0, &connect_v0(&v4)).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 1001, 0, &[]).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 1002, 0, &vec![0; 65536]).err(),
            Some(Error::Size)
        );
    }
}
