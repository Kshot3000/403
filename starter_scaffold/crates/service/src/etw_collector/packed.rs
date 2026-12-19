//! Shared packed UserData readers for offline ETW decoders. Pointers are
//! decoded as 8-byte little-endian values (Windows 10/11 x64). Truncation,
//! trailing bytes and oversize records fail closed.

/// Maximum UserData length accepted by any decoder in this module.
pub const MAX_RECORD_BYTES: usize = u16::MAX as usize;
/// x64 ETW pointer width used by Kernel-File and TCPIP payloads.
pub const POINTER_BYTES: usize = 8;
/// Bound UTF-16 names before allocation. Longer values are rejected.
pub const MAX_WIDE_UNITS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldError {
    Size,
    Truncated,
    Trailing,
    Text,
}

pub struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self, FieldError> {
        if data.len() > MAX_RECORD_BYTES {
            return Err(FieldError::Size);
        }
        Ok(Self(data))
    }

    pub fn take(&mut self, size: usize) -> Result<&'a [u8], FieldError> {
        let (value, rest) = self.0.split_at_checked(size).ok_or(FieldError::Truncated)?;
        self.0 = rest;
        Ok(value)
    }

    pub fn u16(&mut self) -> Result<u16, FieldError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub fn u32(&mut self) -> Result<u32, FieldError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn i32(&mut self) -> Result<i32, FieldError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64, FieldError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub fn pointer(&mut self) -> Result<u64, FieldError> {
        self.u64()
    }

    /// Null-terminated UTF-16LE. Rejects missing terminators. Empty required
    /// strings are handled by the caller.
    pub fn wide(&mut self) -> Result<&'a [u8], FieldError> {
        self.wide_limited(MAX_WIDE_UNITS)
    }

    pub fn wide_limited(&mut self, max_units: usize) -> Result<&'a [u8], FieldError> {
        let units = self
            .0
            .as_chunks::<2>()
            .0
            .iter()
            .position(|unit| *unit == [0, 0])
            .ok_or(FieldError::Truncated)?;
        if units > max_units {
            return Err(FieldError::Text);
        }
        let value = self.take(units * 2)?;
        self.take(2)?;
        Ok(value)
    }

    pub fn finish(&self) -> Result<(), FieldError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(FieldError::Trailing)
        }
    }
}

pub fn utf16_to_string(bytes: &[u8]) -> Result<String, FieldError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(FieldError::Text);
    }
    let mut text = String::with_capacity(bytes.len() / 2 * 3);
    for unit in char::decode_utf16(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes),
    ) {
        text.push(unit.map_err(|_| FieldError::Text)?);
    }
    text.shrink_to_fit();
    Ok(text)
}

pub fn wide_string(fields: &mut Fields<'_>) -> Result<String, FieldError> {
    utf16_to_string(fields.wide()?)
}

pub fn wide_string_limited(
    fields: &mut Fields<'_>,
    max_units: usize,
) -> Result<String, FieldError> {
    utf16_to_string(fields.wide_limited(max_units)?)
}
