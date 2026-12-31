//! Plain facts about how a program file is built, for a person or an AI.
//!
//! Reads the same hostile input as the file model, with the same bounded
//! parser. It never runs the file.

use super::pe::Pe;
use common::shannon_entropy;

/// Windows functions that say something about what a program can do.
const ABILITIES: &[(&str, &[&str])] = &[
    (
        "change other running programs",
        &[
            "createremotethread",
            "writeprocessmemory",
            "virtualallocex",
            "ntunmapviewofsection",
            "queueuserapc",
            "setthreadcontext",
        ],
    ),
    (
        "watch the keyboard",
        &[
            "setwindowshookex",
            "getasynckeystate",
            "registerrawinputdevices",
        ],
    ),
    (
        "read saved passwords",
        &[
            "cryptunprotectdata",
            "credenumerate",
            "credread",
            "vaultenumerateitems",
        ],
    ),
    (
        "use the internet",
        &[
            "internetopen",
            "winhttpopen",
            "urldownloadtofile",
            "httpsendrequest",
            "wsastartup",
        ],
    ),
    (
        "scramble files",
        &["cryptencrypt", "bcryptencrypt", "cryptgenkey"],
    ),
    (
        "start other programs",
        &["createprocess", "shellexecute", "winexec"],
    ),
    (
        "install a service or change the registry",
        &["createservice", "regsetvalue", "regcreatekey"],
    ),
    (
        "notice that it is being examined",
        &[
            "isdebuggerpresent",
            "checkremotedebuggerpresent",
            "ntqueryinformationprocess",
        ],
    ),
    ("raise its own rights", &["adjusttokenprivileges"]),
];

/// Text that is worth showing when it appears inside a program file.
const TELLING: &[&str] = &[
    "http://",
    "https://",
    ".onion",
    "\\currentversion\\run",
    "cmd.exe",
    "cmd /c",
    "powershell",
    "vssadmin",
    "wbadmin",
    "bcdedit",
    "schtasks",
    "mppreference",
    "amsiscanbuffer",
    "login data",
    "\\user data\\default",
    "mozilla\\firefox\\profiles",
    "wallet",
    "bitcoin",
    "monero",
    "api.telegram.org",
    "discord.com/api/webhooks",
    "your files",
    "decrypt",
    "mimikatz",
    "keylog",
];

/// Addresses that are in almost every signed or .NET program.
const ORDINARY: &[&str] = &[
    "schemas.microsoft.com",
    "schemas.xmlsoap.org",
    "www.w3.org",
    "digicert.com",
    "verisign.com",
    "symantec.com",
    "symcb.com",
    "thawte.com",
    "globalsign",
    "sectigo.com",
    "usertrust.com",
    "comodoca.com",
    "go.microsoft.com",
];

const MAX_TEXT_SCAN: usize = 24 * 1024 * 1024;
const MAX_TEXTS: usize = 24;
const MAX_TEXT_CHARS: usize = 160;

#[derive(Debug, Clone, PartialEq)]
pub struct FileReport {
    pub bits: u8,
    /// Seconds since 1970, as the file claims.
    pub built: u32,
    pub sections: Vec<SectionReport>,
    pub libraries: usize,
    pub functions: usize,
    /// What the functions it names would let it do.
    pub abilities: Vec<(&'static str, Vec<String>)>,
    /// Bytes added after the program itself.
    pub extra_bytes: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SectionReport {
    pub name: String,
    pub bytes: usize,
    /// From 0 (all the same) to 8 (random).
    pub randomness: f32,
    pub runs_code: bool,
    pub can_change_itself: bool,
}

/// `None` when `data` is not a Windows program.
pub fn inspect(data: &[u8]) -> Option<FileReport> {
    let pe = Pe::parse(data)?;
    let imports = pe.imports();
    let mut abilities = Vec::new();
    for (ability, needles) in ABILITIES {
        let mut found: Vec<String> = imports
            .iter()
            .flat_map(|(_, functions)| functions)
            .filter(|function| {
                let function = function.to_ascii_lowercase();
                needles.iter().any(|needle| function.starts_with(needle))
            })
            .cloned()
            .collect();
        found.sort();
        found.dedup();
        found.truncate(4);
        if !found.is_empty() {
            abilities.push((*ability, found));
        }
    }
    Some(FileReport {
        bits: if pe.optional.magic == 0x20b { 64 } else { 32 },
        built: pe.timestamp,
        sections: pe
            .sections
            .iter()
            .take(16)
            .map(|section| SectionReport {
                name: section.name.clone(),
                bytes: section.data.len(),
                randomness: shannon_entropy(section.data),
                runs_code: section.characteristics & 0x2000_0000 != 0,
                can_change_itself: section.characteristics & 0xA000_0000 == 0xA000_0000,
            })
            .collect(),
        libraries: imports.len(),
        functions: imports.iter().map(|(_, functions)| functions.len()).sum(),
        abilities,
        extra_bytes: pe.overlay().map_or(0, |extra| extra.len() as u64),
    })
}

/// Text inside a file that hints at what it does, in file order.
pub fn telling_text(data: &[u8]) -> Vec<String> {
    let data = &data[..data.len().min(MAX_TEXT_SCAN)];
    let mut found: Vec<String> = Vec::new();
    // Text in Windows programs is one byte a letter, or two with a zero.
    collect_text(data.iter().copied().map(Some), &mut found);
    for start in 0..2 {
        let (pairs, _) = data.get(start..).unwrap_or_default().as_chunks::<2>();
        let letters = pairs.iter().map(|[low, high]| (*high == 0).then_some(*low));
        collect_text(letters, &mut found);
    }
    found
}

fn collect_text(letters: impl Iterator<Item = Option<u8>>, found: &mut Vec<String>) {
    let mut run = String::new();
    for letter in letters.chain(std::iter::once(None)) {
        match letter {
            Some(byte @ b' '..=b'~') => {
                // Long runs are data. Keep looking at them in pieces.
                run.push(byte as char);
                if run.len() < 1024 {
                    continue;
                }
            }
            _ if run.len() < 6 => {
                run.clear();
                continue;
            }
            _ => {}
        }
        if found.len() < MAX_TEXTS {
            keep_telling(&run, found);
        }
        run.clear();
    }
}

fn keep_telling(run: &str, found: &mut Vec<String>) {
    let lower = run.to_ascii_lowercase();
    if ORDINARY.iter().any(|ordinary| lower.contains(ordinary)) {
        return;
    }
    let Some(at) = TELLING.iter().filter_map(|word| lower.find(word)).min() else {
        return;
    };
    // The run is plain ASCII, so any index is a letter boundary.
    let start = at.saturating_sub(40);
    let text = run[start..run.len().min(start + MAX_TEXT_CHARS)].trim();
    if !found.iter().any(|known| known == text) {
        found.push(text.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &[u8] = include_bytes!("../../testdata/setuptools-cli-32.bin");

    #[test]
    fn describes_a_real_program() {
        let report = inspect(PROGRAM).unwrap();
        assert_eq!(report.bits, 32);
        assert!(report.functions > 20, "{report:?}");
        assert!(report
            .sections
            .iter()
            .any(|s| s.name == ".text" && s.runs_code));
        assert!(report.sections.iter().all(|s| !s.can_change_itself));
        let starts = report
            .abilities
            .iter()
            .find(|(ability, _)| *ability == "start other programs");
        assert!(starts.is_some(), "{:?}", report.abilities);
        assert!(inspect(b"MZ").is_none());
        assert!(inspect(b"plain text").is_none());
    }

    #[test]
    fn damaged_files_do_not_panic() {
        for length in (0..PROGRAM.len()).step_by(977) {
            let _ = inspect(&PROGRAM[..length]);
            let _ = telling_text(&PROGRAM[..length]);
        }
    }

    #[test]
    fn finds_narrow_and_wide_text_and_skips_ordinary_addresses() {
        let mut data =
            b"\x01\x02http://203.0.113.9/gate.php\0\x05http://schemas.microsoft.com/x\0".to_vec();
        // An odd offset, as text in a file can start anywhere.
        data.push(7);
        for letter in "cmd.exe /c vssadmin delete shadows".bytes() {
            data.extend([letter, 0]);
        }
        let found = telling_text(&data);
        assert_eq!(
            found,
            [
                "http://203.0.113.9/gate.php",
                "cmd.exe /c vssadmin delete shadows"
            ]
        );
    }
}
