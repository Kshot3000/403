//! Decode packed Microsoft-Windows-Kernel-File UserData for create, write and
//! rename. Entropy is computed from a caller-supplied sample, or from a bounded
//! read of the written file when Kernel-File Write events carry no payload.
//! Layout reference:
//! https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-Kernel-File.xml

use super::{
    packed::{wide_string, FieldError, Fields, POINTER_BYTES},
    GUID_KERNEL_FILE,
};
use common::shannon_entropy;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const PROVIDER: Uuid = match Uuid::try_parse(GUID_KERNEL_FILE) {
    Ok(id) => id,
    Err(_) => panic!("invalid Kernel-File GUID"),
};

/// `IoStatusBlock.Information` of an open that made a new file.
pub const FILE_CREATED: u64 = 2;

/// Maximum sample measured for Shannon entropy. Extra bytes are ignored so a
/// huge write cannot inflate RAM while still scoring the leading payload.
pub const MAX_SAMPLE_BYTES: usize = 64 * 1024;

/// Kernel-File paths longer than this are refused so a malformed ETW name
/// cannot force an unbounded allocation or filesystem walk.
pub const MAX_SAMPLE_PATH_CHARS: usize = 32_768;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Create {
        irp: u64,
        file_object: u64,
        file_name: String,
        /// The kernel's "new file" event. It is also raised when an existing file
        /// is emptied, so only [`Record::Finished`] tells the two apart.
        reported_new: bool,
    },
    /// An operation ended. For an open, `result` is [`FILE_CREATED`] when the
    /// file did not exist before.
    Finished {
        irp: u64,
        result: u64,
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
    Delete {
        file_object: u64,
        path: String,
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

/// Resolve an ETW Kernel-File path to a filesystem path the sampler can open.
///
/// Accepts DOS paths (`C:\...`), NT prefixes (`\??\C:\...`, `\\?\C:\...`), and
/// Linux absolute paths used by offline tests. `\Device\HarddiskVolumeN\...`
/// names are mapped to a drive letter on Windows. Unrecognized or oversized
/// paths return `None`, so the write counts as unmeasured.
pub fn resolve_sample_path(etw_path: &str) -> Option<PathBuf> {
    let trimmed = etw_path.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SAMPLE_PATH_CHARS
        || trimmed.contains('\0')
        || trimmed.split(['\\', '/']).any(|segment| segment == "..")
    {
        return None;
    }
    let stripped = strip_nt_prefix(trimmed);
    if is_dos_path(stripped) {
        return Some(PathBuf::from(stripped.replace('/', "\\")));
    }
    if stripped.starts_with('/') {
        return Some(PathBuf::from(stripped));
    }
    #[cfg(windows)]
    {
        if stripped.starts_with(r"\Device\") {
            return map_nt_device_path(stripped).map(PathBuf::from);
        }
    }
    None
}

/// What the start of a written file looks like.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    pub entropy: f32,
    /// It starts the way a compressed file with this name should, like a photo,
    /// a zip or a Word document. Encryption would have destroyed that.
    pub intact: bool,
}

impl Sample {
    pub fn of(path: &str, bytes: &[u8]) -> Self {
        Self {
            entropy: written_entropy(bytes),
            intact: starts_as_named(path, bytes),
        }
    }
}

/// First bytes of common compressed formats, where they stand, and the file
/// extensions they belong to. A file whose name and start disagree is not
/// intact, so a program cannot hide by giving its output a photo's first bytes.
const FORMATS: &[(usize, &[u8], &[&str])] = &[
    (0, &[0xFF, 0xD8, 0xFF], &["jpg", "jpeg", "jfif"]),
    (0, b"\x89PNG\r\n\x1a\n", &["png"]),
    (0, b"GIF8", &["gif"]),
    (0, b"RIFF", &["webp", "avi", "wav"]),
    (0, b"%PDF", &["pdf"]),
    (
        0,
        b"PK\x03\x04",
        &[
            "zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "epub",
            "jar", "apk", "nupkg", "vsix", "whl",
        ],
    ),
    (0, b"7z\xBC\xAF\x27\x1C", &["7z"]),
    (0, b"Rar!", &["rar"]),
    (0, &[0x1F, 0x8B], &["gz", "tgz"]),
    (0, &[0x28, 0xB5, 0x2F, 0xFD], &["zst"]),
    (0, b"BZh", &["bz2"]),
    (0, b"\xFD7zXZ", &["xz"]),
    (0, b"MSCF", &["cab"]),
    (0, b"wOF", &["woff", "woff2"]),
    (
        4,
        b"ftyp",
        &["mp4", "m4a", "m4v", "mov", "heic", "heif", "avif", "3gp"],
    ),
    (0, &[0x1A, 0x45, 0xDF, 0xA3], &["mkv", "webm"]),
    (0, b"ID3", &["mp3"]),
    (0, &[0xFF, 0xFB], &["mp3"]),
    (0, b"OggS", &["ogg", "opus"]),
    (0, b"fLaC", &["flac"]),
];

fn starts_as_named(path: &str, bytes: &[u8]) -> bool {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let Some((_, extension)) = name.rsplit_once('.') else {
        return false;
    };
    FORMATS.iter().any(|(at, magic, extensions)| {
        bytes.get(*at..).is_some_and(|rest| rest.starts_with(magic))
            && extensions
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

/// Read up to [`MAX_SAMPLE_BYTES`] from `etw_path` and describe them.
///
/// Missing, unreadable, empty, or non-file targets return `None`. A file is
/// empty here when it is sampled before the write that raised the event lands.
pub fn sample_written(etw_path: &str) -> Option<Sample> {
    let path = resolve_sample_path(etw_path)?;
    let metadata = fs::metadata(&path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let mut file = open_sample_file(&path).ok()?;
    let mut buf = [0u8; MAX_SAMPLE_BYTES];
    let mut filled = 0usize;
    while filled < MAX_SAMPLE_BYTES {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return None,
        }
    }
    (filled > 0).then(|| Sample::of(etw_path, &buf[..filled]))
}

fn strip_nt_prefix(path: &str) -> &str {
    path.strip_prefix(r"\??\")
        .or_else(|| path.strip_prefix(r"\\?\"))
        .unwrap_or(path)
}

fn is_dos_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn open_sample_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Share read/write/delete so a still-open writer cannot stall sampling.
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }
    options.open(path)
}

/// Every write is resolved, so drive letters are looked up at most once per
/// [`DRIVE_MAP_TTL`]. A drive mounted since then is found on the next refresh.
#[cfg(windows)]
fn map_nt_device_path(nt_path: &str) -> Option<String> {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const DRIVE_MAP_TTL: Duration = Duration::from_secs(5);
    static DRIVES: Mutex<Option<(Instant, Vec<(String, char)>)>> = Mutex::new(None);

    let rest = nt_path.strip_prefix(r"\Device\")?;
    let (volume, suffix) = rest.split_once('\\').unwrap_or((rest, ""));
    if volume.is_empty() {
        return None;
    }
    let device = format!(r"\Device\{volume}");
    let mut drives = DRIVES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if drives
        .as_ref()
        .is_none_or(|(read_at, _)| read_at.elapsed() >= DRIVE_MAP_TTL)
    {
        *drives = Some((Instant::now(), query_drives()));
    }
    let (_, known) = drives.as_ref()?;
    let (_, letter) = known
        .iter()
        .find(|(target, _)| target.eq_ignore_ascii_case(&device))?;
    Some(format!(r"{letter}:\{suffix}"))
}

#[cfg(windows)]
fn query_drives() -> Vec<(String, char)> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

    let mut drives = Vec::new();
    for letter in 'A'..='Z' {
        let wide: Vec<u16> = format!("{letter}:")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut target = [0u16; 512];
        let written =
            unsafe { QueryDosDeviceW(wide.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if written == 0 {
            continue;
        }
        let end = target
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(target.len());
        drives.push((String::from_utf16_lossy(&target[..end]), letter));
    }
    drives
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

/// True for a record worth queueing. Every operation reports its end, so only
/// those that can mean "a new file was made" are kept.
pub fn is_wanted(id: u16, data: &[u8]) -> bool {
    is_tracked(id) && (id != 24 || data.get(8..16) == Some(FILE_CREATED.to_le_bytes().as_slice()))
}

/// True for the events [`decode`] understands. The provider also reports every
/// read, close and query, which would crowd writes out of the bounded intake.
pub fn is_tracked(id: u16) -> bool {
    matches!(id, 12 | 16 | 19 | 24 | 26 | 27 | 30)
}

/// Accept only the listed create/write/rename layouts. Unknown versions fail
/// closed instead of being guessed from payload length.
pub fn decode(provider: Uuid, id: u16, version: u8, data: &[u8]) -> Result<Record, Error> {
    if provider != PROVIDER {
        return Err(Error::Unsupported);
    }
    let mut fields = Fields::new(data)?;
    match (id, version) {
        (24, 0) => {
            let irp = fields.pointer()?;
            let result = fields.pointer()?;
            fields.u32()?; // Status
            fields.finish()?;
            Ok(Record::Finished { irp, result })
        }
        (12 | 30, 0 | 1) => {
            let irp = fields.pointer()?;
            skip_v0_thread(&mut fields, version)?;
            let file_object = fields.pointer()?;
            skip_v1_thread(&mut fields, version)?;
            fields.take(12)?; // CreateOptions, CreateAttributes, ShareAccess
            let file_name = name(&mut fields)?;
            fields.finish()?;
            Ok(Record::Create {
                irp,
                file_object,
                file_name,
                reported_new: id == 30,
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
        (26 | 27, 0 | 1) => {
            fields.pointer()?; // Irp
            skip_v0_thread(&mut fields, version)?;
            let file_object = fields.pointer()?;
            let file_key = fields.pointer()?;
            fields.pointer()?; // ExtraInformation
            skip_v1_thread(&mut fields, version)?;
            fields.u32()?; // InfoClass
            let path = name(&mut fields)?;
            fields.finish()?;
            Ok(if id == 26 {
                Record::Delete { file_object, path }
            } else {
                Record::Rename {
                    file_object,
                    file_key,
                    path: Some(path),
                }
            })
        }
        _ => Err(Error::Unsupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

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
                    irp: 0x11,
                    file_object: 0x33,
                    file_name: r"\Device\HarddiskVolume1\a.txt".into(),
                    reported_new: false,
                }
            );
            assert_eq!(
                decode(PROVIDER, 30, version, &create(version, r"C:\Temp\drop.bin")).unwrap(),
                Record::Create {
                    irp: 0x11,
                    file_object: 0x33,
                    file_name: r"C:\Temp\drop.bin".into(),
                    reported_new: true,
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
    fn resolve_sample_path_accepts_dos_nt_and_unix_forms() {
        assert_eq!(
            resolve_sample_path(r"C:\Users\Public\doc.locked").as_deref(),
            Some(Path::new(r"C:\Users\Public\doc.locked"))
        );
        assert_eq!(
            resolve_sample_path(r"\??\C:\Users\Public\doc.locked").as_deref(),
            Some(Path::new(r"C:\Users\Public\doc.locked"))
        );
        assert_eq!(
            resolve_sample_path(r"\\?\D:\Temp\locker.bin").as_deref(),
            Some(Path::new(r"D:\Temp\locker.bin"))
        );
        assert_eq!(
            resolve_sample_path("/tmp/403-sample.bin").as_deref(),
            Some(Path::new("/tmp/403-sample.bin"))
        );
        assert!(resolve_sample_path("").is_none());
        assert!(resolve_sample_path(r"C:\Users\..\Windows\notepad.exe").is_none());
        assert!(resolve_sample_path(&"A".repeat(MAX_SAMPLE_PATH_CHARS + 1)).is_none());
        #[cfg(not(windows))]
        assert!(resolve_sample_path(r"\Device\HarddiskVolume1\Users\Public\a.bin").is_none());
    }

    #[test]
    fn sample_written_reads_a_bounded_file_prefix() {
        let dir = std::env::temp_dir().join(format!(
            "403-entropy-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let high_path = dir.join("high.bin");
        let low_path = dir.join("low.bin");
        let huge_path = dir.join("huge.bin");
        let high: Vec<u8> = (0..=255).cycle().take(4096).collect();
        fs::write(&high_path, &high).unwrap();
        fs::write(&low_path, [0x41u8; 512]).unwrap();
        let mut huge = high.clone();
        huge.extend(std::iter::repeat_n(0x7f, MAX_SAMPLE_BYTES));
        fs::write(&huge_path, &huge).unwrap();

        let high_entropy = sample_written(high_path.to_str().unwrap()).unwrap().entropy;
        let low_entropy = sample_written(low_path.to_str().unwrap()).unwrap().entropy;
        let huge_entropy = sample_written(huge_path.to_str().unwrap()).unwrap().entropy;
        assert!(high_entropy > 7.2, "high_entropy={high_entropy}");
        assert_eq!(low_entropy, 0.0);
        assert!(
            (huge_entropy - written_entropy(&huge[..MAX_SAMPLE_BYTES])).abs() < 1e-5,
            "huge_entropy={huge_entropy}"
        );
        assert!(sample_written(dir.join("missing.bin").to_str().unwrap()).is_none());
        assert!(sample_written(dir.to_str().unwrap()).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_shares_the_rename_path_layout() {
        for version in 0..=1 {
            assert_eq!(
                decode(PROVIDER, 26, version, &rename_path(version, r"C:\a.txt")).unwrap(),
                Record::Delete {
                    file_object: 0x33,
                    path: r"C:\a.txt".into(),
                }
            );
        }
    }

    #[test]
    fn only_ends_that_made_a_file_are_wanted() {
        let end = |result: u64| {
            let mut data = ptr(0x11).to_vec();
            data.extend(ptr(result));
            data.extend([0; 4]);
            data
        };
        assert_eq!(
            decode(PROVIDER, 24, 0, &end(2)).unwrap(),
            Record::Finished {
                irp: 0x11,
                result: FILE_CREATED
            }
        );
        assert!(is_wanted(24, &end(2)));
        assert!(!is_wanted(24, &end(3)) && !is_wanted(24, &[0; 8]));
        assert!(is_wanted(16, &[]) && !is_wanted(15, &end(2)));
    }

    #[test]
    fn a_compressed_file_is_intact_only_under_its_own_name() {
        let photo = [0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3];
        assert!(starts_as_named(r"C:\Users\Sam\beach.JPG", &photo));
        assert!(!starts_as_named(r"C:\Users\Sam\beach.jpg.locked", &photo));
        assert!(!starts_as_named(r"C:\Users\Sam\taxes.docx", &photo));
        assert!(!starts_as_named(r"C:\Users\Sam.jpg\beach", &photo));
        assert!(starts_as_named("/home/sam/taxes.docx", b"PK\x03\x04...."));
        assert!(starts_as_named("clip.mp4", b"\0\0\0\x18ftypmp42"));
        assert!(!starts_as_named("clip.mp4", b"ft"));
        assert!(!starts_as_named("beach.jpg", b""));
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

    #[test]
    fn tracked_ids_match_the_decoder() {
        for id in 0..=64 {
            let known = (0..=1).any(|version| {
                !matches!(
                    decode(PROVIDER, id, version, &[0; 8]),
                    Err(Error::Unsupported)
                )
            });
            assert_eq!(is_tracked(id), known, "event {id}");
        }
    }
}
