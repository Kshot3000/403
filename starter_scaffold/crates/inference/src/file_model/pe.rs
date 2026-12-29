//! Reads the parts of a Windows program file that the file model needs.
//!
//! The model was trained on output of the Python `pefile` library, so odd and
//! damaged files are read the way `pefile` 2024.8.26 reads them. The input is
//! hostile: every read is bounds checked and every loop has a fixed limit.

use super::tables::{OLEAUT32, WS2_32, WSOCK32};
use std::collections::{HashMap, HashSet};

const MAX_IMPORT_SYMBOLS: u32 = 0x2000;
const MAX_SECTIONS: usize = 0x800;
const MAX_NAME: u64 = 0x200;

pub struct Section<'a> {
    pub name: String,
    pub virtual_size: u32,
    virtual_address: u32,
    pub raw_size: u32,
    raw_pointer: u32,
    pub characteristics: u32,
    pub data: &'a [u8],
    address_adjusted: u64,
    pointer_adjusted: u64,
    size_in_memory: u64,
}

impl Section<'_> {
    fn contains(&self, rva: u64) -> bool {
        (self.address_adjusted..self.address_adjusted + self.size_in_memory).contains(&rva)
    }

    fn offset(&self, rva: u64) -> u64 {
        (rva + self.pointer_adjusted).saturating_sub(self.address_adjusted)
    }
}

#[derive(Default)]
pub struct Optional {
    pub offset: usize,
    pub magic: u16,
    pub linker: [u8; 2],
    pub size_of_code: u32,
    pub size_of_initialized: u32,
    pub size_of_uninitialized: u32,
    pub entry_point: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    file_alignment: u32,
    /// Operating system, image and subsystem versions, major then minor.
    pub versions: [u16; 6],
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    /// Stack reserve and commit, then heap reserve and commit.
    pub memory: [u64; 4],
    pub directory_count: u32,
}

pub struct Pe<'a> {
    data: &'a [u8],
    header_end: usize,
    pub machine: u16,
    pub section_count: u16,
    pub timestamp: u32,
    pub symbol_table: u32,
    pub symbol_count: u32,
    pub optional_size: u16,
    pub characteristics: u16,
    pub optional: Optional,
    /// Address and size.
    pub directories: Vec<(u32, u32)>,
    pub sections: Vec<Section<'a>>,
}

fn slice(data: &[u8], start: u64, end: u64) -> &[u8] {
    let length = data.len() as u64;
    let end = end.min(length) as usize;
    let start = start.min(length) as usize;
    data.get(start..end).unwrap_or(&[])
}

pub fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

pub fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// Valid UTF-8 parts of a section name, without the zero padding.
fn section_name(raw: &[u8]) -> String {
    let start = raw.iter().position(|b| *b != 0).unwrap_or(raw.len());
    let end = raw.iter().rposition(|b| *b != 0).map_or(start, |at| at + 1);
    let kept: String = raw[start..end].utf8_chunks().map(|c| c.valid()).collect();
    kept.to_lowercase()
}

impl Optional {
    fn read(data: &[u8], offset: usize) -> Option<(Self, usize)> {
        let available = slice(data, offset as u64, offset as u64 + 0x200);
        let wide = u16_at(available, 0)? == 0x20b;
        let length = if wide { 112 } else { 96 };
        if available.len() < if wide { 73 } else { 69 } {
            return None;
        }
        let mut raw = available.to_vec();
        raw.resize(raw.len().max(length), 0);
        let word = |at| u16_at(&raw, at);
        let long = |at| u32_at(&raw, at);
        let size = |index: usize| {
            if wide {
                u64_at(&raw, 72 + index * 8)
            } else {
                long(72 + index * 4).map(u64::from)
            }
        };
        let header = Self {
            offset,
            magic: word(0)?,
            linker: [raw[2], raw[3]],
            size_of_code: long(4)?,
            size_of_initialized: long(8)?,
            size_of_uninitialized: long(12)?,
            entry_point: long(16)?,
            base_of_code: long(20)?,
            image_base: if wide {
                u64_at(&raw, 24)?
            } else {
                long(28)?.into()
            },
            section_alignment: long(32)?,
            file_alignment: long(36)?,
            versions: [
                word(40)?,
                word(42)?,
                word(44)?,
                word(46)?,
                word(48)?,
                word(50)?,
            ],
            size_of_image: long(56)?,
            size_of_headers: long(60)?,
            checksum: long(64)?,
            subsystem: word(68)?,
            dll_characteristics: word(70)?,
            memory: [size(0)?, size(1)?, size(2)?, size(3)?],
            directory_count: long(length - 4)?,
        };
        Some((header, length))
    }

    fn align_section(&self, address: u32) -> u64 {
        let alignment = if self.section_alignment < 0x1000 {
            self.file_alignment
        } else {
            self.section_alignment
        };
        // An alignment of zero leaves the address as it is.
        u64::from(address - address.checked_rem(alignment).unwrap_or(0))
    }
}

impl<'a> Pe<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.get(..2)? != b"MZ" || data.len() < 64 {
            return None;
        }
        let nt = u32_at(data, 60)? as usize;
        if data.get(nt..nt.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let file = nt + 4;
        let optional_offset = file + 20;
        let optional_size = u16_at(data, file + 16)?;
        let (optional, optional_length) = Optional::read(data, optional_offset)?;

        let mut directories = Vec::new();
        for index in 0..(optional.directory_count & 0x7fff_ffff).min(16) as usize {
            let at = optional_offset + optional_length + index * 8;
            if at >= data.len() {
                break;
            }
            let mut entry = [0u8; 8];
            let found = slice(data, at as u64, at as u64 + 8);
            entry[..found.len()].copy_from_slice(found);
            directories.push((u32_at(&entry, 0)?, u32_at(&entry, 4)?));
        }

        let mut pe = Self {
            data,
            header_end: 0,
            machine: u16_at(data, file)?,
            section_count: u16_at(data, file + 2)?,
            timestamp: u32_at(data, file + 4)?,
            symbol_table: u32_at(data, file + 8)?,
            symbol_count: u32_at(data, file + 12)?,
            optional_size,
            characteristics: u16_at(data, file + 18)?,
            optional,
            directories,
            sections: Vec::new(),
        };
        let table = optional_offset + usize::from(optional_size);
        pe.read_sections(table);
        let table_end = if pe.sections.is_empty() {
            table
        } else {
            table + 40 * usize::from(pe.section_count)
        };
        pe.header_end = pe
            .sections
            .iter()
            .filter(|section| section.raw_pointer > 0)
            .map(|section| (section.raw_pointer & !0x1ff) as usize)
            .min()
            .filter(|lowest| *lowest != 0 && *lowest >= table_end)
            .unwrap_or(table_end);
        Some(pe)
    }

    fn read_sections(&mut self, table: usize) {
        let length = self.data.len() as u64;
        for index in 0..usize::from(self.section_count).min(MAX_SECTIONS) {
            let at = table + index * 40;
            let Some(raw) = self.data.get(at..at + 40) else {
                break;
            };
            if raw.iter().all(|byte| *byte == 0) {
                break;
            }
            let field = |at| u32_at(raw, at).unwrap_or(0);
            let (virtual_size, virtual_address) = (field(8), field(12));
            let (raw_size, raw_pointer) = (field(16), field(20));
            let address_adjusted = self.optional.align_section(virtual_address);
            let alignment = self.optional.file_alignment;
            let faults = [
                u64::from(raw_size) + u64::from(raw_pointer) > length,
                u64::from(raw_pointer & !0x1ff) > length,
                virtual_size > 0x1000_0000,
                address_adjusted > 0x1000_0000,
                alignment != 0 && raw_pointer % alignment != 0,
            ];
            if faults.into_iter().filter(|fault| *fault).count() >= 3 {
                break;
            }
            let same = self.optional.section_alignment < 0x1000 && raw_pointer == virtual_address;
            let pointer_adjusted = u64::from(if same {
                virtual_address
            } else {
                raw_pointer & !0x1ff
            });
            let raw_end = u64::from(raw_pointer) + u64::from(raw_size);
            let end = (pointer_adjusted + u64::from(raw_size)).min(raw_end);
            let size_in_memory = if length < pointer_adjusted + u64::from(raw_size) {
                virtual_size
            } else {
                raw_size.max(virtual_size)
            };
            self.sections.push(Section {
                name: section_name(&raw[..8]),
                virtual_size,
                virtual_address,
                raw_size,
                raw_pointer,
                characteristics: field(36),
                data: slice(self.data, pointer_adjusted, end),
                address_adjusted,
                pointer_adjusted,
                size_in_memory: size_in_memory.into(),
            });
        }
        self.sections.sort_by_key(|section| section.virtual_address);
        for index in 1..self.sections.len() {
            let next = self.sections[index].virtual_address;
            let section = &mut self.sections[index - 1];
            if next > section.virtual_address
                && section.address_adjusted + section.size_in_memory > next.into()
            {
                section.size_in_memory = u64::from(next) - section.address_adjusted;
            }
        }
    }

    fn section_at(&self, rva: u64) -> Option<&Section<'a>> {
        self.sections.iter().find(|section| section.contains(rva))
    }

    fn offset_of(&self, rva: u64) -> Option<u64> {
        match self.section_at(rva) {
            Some(section) => Some(section.offset(rva)),
            None => (rva < self.data.len() as u64).then_some(rva),
        }
    }

    fn section_bytes(&self, section: &Section<'_>, rva: u64, length: u64) -> &'a [u8] {
        let start = section.offset(rva);
        let raw_end = u64::from(section.raw_pointer) + u64::from(section.raw_size);
        slice(self.data, start, (start + length).min(raw_end))
    }

    fn read(&self, rva: u64, length: u64) -> Option<&'a [u8]> {
        if let Some(section) = self.section_at(rva) {
            return Some(self.section_bytes(section, rva, length));
        }
        let header = self.data.get(..self.header_end).unwrap_or(self.data);
        if rva < header.len() as u64 {
            return Some(slice(header, rva, rva + length));
        }
        (rva < self.data.len() as u64).then(|| slice(self.data, rva, rva + length))
    }

    fn text(&self, rva: u64, length: u64) -> &'a [u8] {
        let bytes = match self.section_at(rva) {
            Some(section) => self.section_bytes(section, rva, length),
            None => slice(self.data, rva, rva.saturating_add(length)),
        };
        let end = bytes.iter().position(|byte| *byte == 0);
        &bytes[..end.unwrap_or(bytes.len())]
    }

    /// The section that holds the first instruction, or the first executable one.
    pub fn entry_section(&self) -> &str {
        let entry = u64::from(self.optional.entry_point);
        self.sections
            .iter()
            .rev()
            .find(|section| section.contains(entry))
            .filter(|section| !section.name.is_empty())
            .or_else(|| {
                self.sections.iter().find(|section| {
                    section.characteristics & 0x2000_0000 != 0 && !section.name.is_empty()
                })
            })
            .map_or("", |section| &section.name)
    }

    /// Data after the end of everything that the headers describe.
    pub fn overlay(&self) -> Option<&'a [u8]> {
        const SECURITY: usize = 4;
        let length = self.data.len() as u64;
        let sections = self
            .sections
            .iter()
            .map(|section| u64::from(section.raw_pointer) + u64::from(section.raw_size));
        let directories = self
            .directories
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != SECURITY)
            .filter_map(|(_, (rva, size))| Some(self.offset_of((*rva).into())? + u64::from(*size)));
        let end = std::iter::once(self.optional.offset as u64 + u64::from(self.optional_size))
            .chain(sections)
            .chain(directories)
            .filter(|end| *end <= length)
            .max()
            .unwrap_or(0);
        (end < length).then(|| slice(self.data, end, length))
    }

    /// Compiler records from the Rich header: record id and count.
    pub fn rich_header(&self) -> Vec<(u32, u32)> {
        const RICH: u32 = 0x6863_6952;
        let Some(area) = self.data.get(0x80..self.optional.offset) else {
            return Vec::new();
        };
        let Some(found) = area.windows(4).position(|window| window == b"Rich") else {
            return Vec::new();
        };
        let words: Vec<u32> = slice(self.data, 0x80, 0x80 + found as u64 + 8)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_le_bytes(*word))
            .collect();
        let key = words.iter().position(|word| *word == RICH);
        let Some(key) = key.and_then(|at| words.get(at + 1)) else {
            return Vec::new();
        };
        words
            .get(4..)
            .unwrap_or_default()
            .as_chunks::<2>()
            .0
            .iter()
            .take_while(|[id, _]| *id != RICH)
            .map(|[id, count]| (id ^ key, count ^ key))
            .collect()
    }

    /// Libraries and the functions taken from each, in file order.
    pub fn imports(&self) -> Vec<(String, Vec<String>)> {
        let mut libraries: Vec<(String, Vec<String>)> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let Some(&(start, _)) = self.directories.get(1).filter(|entry| entry.0 != 0) else {
            return libraries;
        };
        let mut rva = u64::from(start);
        let mut errors = 0;
        let mut symbols = 0;
        while let Some(raw) = self.read(rva, 20) {
            if raw.len() < 20 || raw.iter().all(|byte| *byte == 0) {
                break;
            }
            let Some(offset) = self.offset_of(rva) else {
                break;
            };
            let field = |at| u64::from(u32_at(raw, at).unwrap_or(0));
            let (lookup, name, address) = (field(0), field(12), field(16));
            rva += 20;
            let limit = if rva > lookup || rva > address {
                rva.saturating_sub(lookup).max(rva.saturating_sub(address))
            } else {
                (self.data.len() as u64).saturating_sub(offset)
            };
            let functions = self
                .import_functions(lookup, address, limit, &mut symbols)
                .unwrap_or_default();
            if errors > 5 {
                break;
            }
            if functions.is_empty() {
                errors += 1;
                continue;
            }
            let library = self.text(name, MAX_NAME);
            let allowed =
                |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(b);
            let library = if library.iter().all(allowed) {
                String::from_utf8_lossy(library).into_owned()
            } else {
                "*invalid*".to_string()
            };
            if library.is_empty() {
                continue;
            }
            let functions = functions
                .into_iter()
                .map(|function| match function {
                    Import::Name(name) => name,
                    Import::Ordinal(ordinal) => ordinal_name(&library, ordinal),
                })
                .collect();
            // A library listed twice keeps its place and its last list.
            match index.get(&library) {
                Some(at) => libraries[*at].1 = functions,
                None => {
                    index.insert(library.clone(), libraries.len());
                    libraries.push((library, functions));
                }
            }
        }
        libraries
    }

    fn import_functions(
        &self,
        lookup: u64,
        address: u64,
        limit: u64,
        symbols: &mut u32,
    ) -> Option<Vec<Import>> {
        let wide = self.optional.magic == 0x20b;
        let by_name = self.import_table(lookup, limit, wide, symbols);
        let by_address = self.import_table(address, limit, wide, symbols);
        let table = by_name
            .filter(|table| !table.is_empty())
            .or(by_address.filter(|table| !table.is_empty()))?;
        let (flag, mask) = if wide {
            (1 << 63, !(1 << 63))
        } else {
            (1 << 31, 0x7fff_ffff)
        };
        let mut functions = Vec::with_capacity(table.len());
        let mut invalid = 0;
        for (index, entry) in table.into_iter().enumerate() {
            if entry & flag != 0 {
                if entry & 0xffff != 0 {
                    functions.push(Import::Ordinal((entry & 0xffff) as u16));
                }
                continue;
            }
            self.read(entry & mask, 2)?;
            let name = self.text(entry + 2, MAX_NAME);
            self.offset_of(entry + 2)?;
            let allowed = |b: &u8| b.is_ascii_alphanumeric() || b"._?@$()<>".contains(b);
            if !name.iter().all(allowed) {
                if invalid > 1000 && invalid == index {
                    return None;
                }
                invalid += 1;
            } else if !name.is_empty() {
                functions.push(Import::Name(String::from_utf8_lossy(name).into_owned()));
            }
        }
        Some(functions)
    }

    fn import_table(
        &self,
        start: u64,
        limit: u64,
        wide: bool,
        symbols: &mut u32,
    ) -> Option<Vec<u64>> {
        const MAX_SPREAD: u64 = 128 << 20;
        let (size, flag) = if wide { (8, 1 << 63) } else { (4, 1 << 31) };
        let mut table = Vec::new();
        let mut seen = HashSet::new();
        let mut repeated = 0;
        // Lowest and highest address below and above 4 GB.
        let mut spread = [(u64::MAX, 0); 2];
        let mut rva = start;
        while rva != 0 {
            if rva >= start + limit || *symbols > MAX_IMPORT_SYMBOLS {
                break;
            }
            *symbols += 1;
            let too_wide = |(low, high): &(u64, u64)| high.saturating_sub(*low) > MAX_SPREAD;
            if repeated >= 15 || spread.iter().any(too_wide) {
                return Some(Vec::new());
            }
            let raw = self.read(rva, size)?;
            let entry = if wide {
                u64_at(raw, 0)?
            } else {
                u32_at(raw, 0)?.into()
            };
            if (start..=rva).contains(&entry) || entry == 0 {
                break;
            }
            if entry & flag != 0 {
                if entry & 0x7fff_ffff > 0xffff {
                    return Some(Vec::new());
                }
            } else {
                let (low, high) = &mut spread[usize::from(entry >= 1 << 32)];
                (*low, *high) = ((*low).min(entry), (*high).max(entry));
                repeated += u32::from(!seen.insert(entry));
            }
            rva += size;
            table.push(entry);
        }
        Some(table)
    }
}

enum Import {
    Name(String),
    Ordinal(u16),
}

fn ordinal_name(library: &str, ordinal: u16) -> String {
    let known = match library.to_ascii_lowercase().as_str() {
        "oleaut32.dll" => OLEAUT32,
        "ws2_32.dll" => WS2_32,
        "wsock32.dll" => WSOCK32,
        _ => return format!("{library}:ordinal{ordinal}"),
    };
    match known.binary_search_by_key(&ordinal, |(number, _)| *number) {
        Ok(at) => known[at].1.to_string(),
        Err(_) => format!("ord{ordinal}"),
    }
}
