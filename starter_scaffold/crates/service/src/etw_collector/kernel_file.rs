//! Decode packed Microsoft-Windows-Kernel-File UserData for create, write and
//! rename. No native session or filesystem lookup. Entropy is computed only
//! from a caller-supplied sample buffer.
//! Layout reference:
//! https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-Kernel-File.xml

use super::{
    packed::{wide_string, FieldError, Fields, POINTER_BYTES},
    GUID_KERNEL_FILE,
};
use common::shannon_entropy;
use uuid::Uuid;

const PROVIDER: Uuid = match Uuid::try_parse(GUID_KERNEL_FILE) {
    Ok(id) => id,
    Err(_) => panic!("invalid Kernel-File GUID"),
};

/// Maximum sample measured for Shannon entropy. Extra bytes are ignored so a
/// huge write cannot inflate RAM while still scoring the leading payload.
pub const MAX_SAMPLE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Create {
        file_object: u64,
        file_name: String,
    },
    Write {
        file_object: u64,
        file_key: u64,
        io_size: u32,
    },
    Rename {
        file_object: u64,
        file_key: u64,
        path: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Size,
    Truncated,
    Trailing,
    Name,
}

impl From<FieldError> for Error {
    fn from(value: FieldError) -> Self {
        match value {
            FieldError::Size => Self::Size,
            FieldError::Truncated => Self::Truncated,
            FieldError::Trailing => Self::Trailing,
            FieldError::Text => Self::Name,
        }
    }
}

/// Pure-Rust Shannon entropy of a written sample, clamped to 0.0..=8.0.
/// Empty samples score 0.0. Measurement is bounded to [`MAX_SAMPLE_BYTES`].
pub fn written_entropy(sample: &[u8]) -> f32 {
    shannon_entropy(&sample[..sample.len().min(MAX_SAMPLE_BYTES)])
}

fn name(fields: &mut Fields<'_>) -> Result<String, Error> {
    let text = wide_string(fields)?;
    if text.is_empty() {
        return Err(Error::Name);
    }
    Ok(text)
}

fn skip_v0_thread(fields: &mut Fields<'_>, version: u8) -> Result<(), Error> {
    if version == 0 {
        fields.take(POINTER_BYTES)?;
    }
    Ok(())
}

fn skip_v1_thread(fields: &mut Fields<'_>, version: u8) -> Result<(), Error> {
    if version >= 1 {
        fields.u32()?;
    }
    Ok(())
}

/// Accept only the listed create/write/rename layouts. Unknown versions fail
/// closed instead of being guessed from payload length.
pub fn decode(provider: Uuid, id: u16, version: u8, data: &[u8]) -> Result<Record, Error> {
    if provider != PROVIDER {
        return Err(Error::Unsupported);
    }
    let mut fields = Fields::new(data)?;
    match (id, version) {
        (12 | 30, 0 | 1) => {
            fields.pointer()?; // Irp
            skip_v0_thread(&mut fields, version)?;
            let file_object = fields.pointer()?;
            skip_v1_thread(&mut fields, version)?;
            fields.take(12)?; // CreateOptions, CreateAttributes, ShareAccess
            let file_name = name(&mut fields)?;
            fields.finish()?;
            Ok(Record::Create {
                file_object,
                file_name,
            })
        }
        (16, 0 | 1) => {
            fields.u64()?; // ByteOffset
            fields.pointer()?; // Irp
            skip_v0_thread(&mut fields, version)?;
            let file_object = fields.pointer()?;
            let file_key = fields.pointer()?;
            skip_v1_thread(&mut fields, version)?;
            let io_size = fields.u32()?;
            fields.u32()?; // IOFlags
            if version >= 1 {
                fields.u32()?; // ExtraFlags
            }
            fields.finish()?;
            Ok(Record::Write {
                file_object,
                file_key,
                io_size,
            })
        }
        (19, 0 | 1) => {
            fields.pointer()?; // Irp
            skip_v0_thread(&mut fields, version)?;
            let file_object = fields.pointer()?;
            let file_key = fields.pointer()?;
            fields.pointer()?; // ExtraInformation
            skip_v1_thread(&mut fields, version)?;
            fields.u32()?; // InfoClass
            fields.finish()?;
            Ok(Record::Rename {
                file_object,
                file_key,
                path: None,
            })
        }
        (27, 0 | 1) => {
            fields.pointer()?; // Irp
            skip_v0_thread(&mut fields, version)?;
            let file_object = fields.pointer()?;
            let file_key = fields.pointer()?;
            fields.pointer()?; // ExtraInformation
            skip_v1_thread(&mut fields, version)?;
            fields.u32()?; // InfoClass
            let path = name(&mut fields)?;
            fields.finish()?;
            Ok(Record::Rename {
                file_object,
                file_key,
                path: Some(path),
            })
        }
        _ => Err(Error::Unsupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(data: &mut Vec<u8>, text: &str) {
        data.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }

    fn ptr(value: u64) -> [u8; 8] {
        value.to_le_bytes()
    }

    fn create(version: u8, path: &str) -> Vec<u8> {
        let mut data = ptr(0x11).to_vec();
        if version == 0 {
            data.extend(ptr(0x22));
        }
        data.extend(ptr(0x33));
        if version >= 1 {
            data.extend(7u32.to_le_bytes());
        }
        data.extend([0; 12]);
        wide(&mut data, path);
        data
    }

    fn write(version: u8) -> Vec<u8> {
        let mut data = 0u64.to_le_bytes().to_vec();
        data.extend(ptr(0x11));
        if version == 0 {
            data.extend(ptr(0x22));
        }
        data.extend(ptr(0x33));
        data.extend(ptr(0x44));
        if version >= 1 {
            data.extend(7u32.to_le_bytes());
        }
        data.extend(4096u32.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        if version >= 1 {
            data.extend(0u32.to_le_bytes());
        }
        data
    }

    fn rename(version: u8) -> Vec<u8> {
        let mut data = ptr(0x11).to_vec();
        if version == 0 {
            data.extend(ptr(0x22));
        }
        data.extend(ptr(0x33));
        data.extend(ptr(0x44));
        data.extend(ptr(0x55));
        if version >= 1 {
            data.extend(7u32.to_le_bytes());
        }
        data.extend(10u32.to_le_bytes());
        data
    }

    fn rename_path(version: u8, path: &str) -> Vec<u8> {
        let mut data = rename(version);
        wide(&mut data, path);
        data
    }

    #[test]
    fn create_write_and_rename_layouts_decode() {
        for version in 0..=1 {
            assert_eq!(
                decode(
                    PROVIDER,
                    12,
                    version,
                    &create(version, r"\Device\HarddiskVolume1\a.txt")
                )
                .unwrap(),
                Record::Create {
                    file_object: 0x33,
                    file_name: r"\Device\HarddiskVolume1\a.txt".into(),
                }
            );
            assert_eq!(
                decode(PROVIDER, 30, version, &create(version, r"C:\Temp\drop.bin")).unwrap(),
                Record::Create {
                    file_object: 0x33,
                    file_name: r"C:\Temp\drop.bin".into(),
                }
            );
            assert_eq!(
                decode(PROVIDER, 16, version, &write(version)).unwrap(),
                Record::Write {
                    file_object: 0x33,
                    file_key: 0x44,
                    io_size: 4096,
                }
            );
            assert_eq!(
                decode(PROVIDER, 19, version, &rename(version)).unwrap(),
                Record::Rename {
                    file_object: 0x33,
                    file_key: 0x44,
                    path: None,
                }
            );
            assert_eq!(
                decode(
                    PROVIDER,
                    27,
                    version,
                    &rename_path(version, r"C:\Users\Public\locked.bin")
                )
                .unwrap(),
                Record::Rename {
                    file_object: 0x33,
                    file_key: 0x44,
                    path: Some(r"C:\Users\Public\locked.bin".into()),
                }
            );
        }
    }

    #[test]
    fn high_and_low_entropy_samples_are_scored() {
        let low = [0x41u8; 256];
        let high: Vec<u8> = (0..=255).collect();
        assert_eq!(written_entropy(&low), 0.0);
        assert!((written_entropy(&high) - 8.0).abs() < 1e-5);
        assert_eq!(written_entropy(&[]), 0.0);
        let oversized = vec![0x7f; MAX_SAMPLE_BYTES + 32];
        assert_eq!(written_entropy(&oversized), 0.0);
    }

    #[test]
    fn truncated_trailing_and_unknown_records_fail_closed() {
        for (id, version, mut bytes) in [
            (12, 0, create(0, "a.txt")),
            (12, 1, create(1, "a.txt")),
            (16, 1, write(1)),
            (27, 1, rename_path(1, "b.txt")),
        ] {
            for len in 0..bytes.len() {
                assert!(decode(PROVIDER, id, version, &bytes[..len]).is_err());
            }
            bytes.push(0);
            assert_eq!(
                decode(PROVIDER, id, version, &bytes).err(),
                Some(Error::Trailing)
            );
        }
        assert_eq!(
            decode(Uuid::nil(), 12, 1, &create(1, "a.txt")).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 15, 1, &write(1)).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 12, 2, &create(1, "a.txt")).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            decode(PROVIDER, 12, 1, &vec![0; 65536]).err(),
            Some(Error::Size)
        );
        let mut blank = ptr(0x11).to_vec();
        blank.extend(ptr(0x33));
        blank.extend(7u32.to_le_bytes());
        blank.extend([0; 12]);
        wide(&mut blank, "");
        assert_eq!(decode(PROVIDER, 12, 1, &blank).err(), Some(Error::Name));
    }
}
