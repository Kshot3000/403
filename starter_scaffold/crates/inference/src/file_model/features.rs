//! Turns a program file into the numbers that the file model scores.
//!
//! Positions and values match version 3 of the EMBER features, so the model
//! can be trained on the public EMBER2024 data. Export names, signature details
//! and parser warnings are left out: they stay zero here and in training.

use super::pe::{u16_at, u32_at, Pe};
use super::tables::{DLL_FLAGS, IMAGE_FLAGS, MACHINES, PATTERNS, SECTION_FLAGS, SUBSYSTEMS};
use regex::bytes::{RegexSet, RegexSetBuilder};
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Length of the feature vector.
pub const FILE_FEATURE_COUNT: usize = 2472;
const EXPORTS: usize = 129;
const SKIPPED_FLAGS: usize = 2;

/// The feature vector, or `None` when `data` is not a Windows program.
pub fn file_features(data: &[u8]) -> Option<Vec<f32>> {
    let pe = Pe::parse(data)?;
    let mut out: Vec<f64> = Vec::with_capacity(FILE_FEATURE_COUNT);
    let counts = byte_counts(data);

    out.extend([data.len() as f64, entropy(&counts, data.len()), 1.0]);
    out.extend(data.iter().take(4).map(|byte| f64::from(*byte)));
    out.extend(counts.iter().map(|count| *count as f64 / data.len() as f64));
    byte_entropy(data, &mut out);
    strings(data, &mut out);
    header(data, &pe, &mut out)?;
    sections(data, &pe, &mut out);
    imports(&pe, &mut out);
    out.extend([0.0; EXPORTS]);
    directories(&pe, &mut out);
    rich_header(&pe, &mut out);

    debug_assert_eq!(out.len(), FILE_FEATURE_COUNT);
    Some(out.into_iter().map(|value| value as f32).collect())
}

fn byte_counts(data: &[u8]) -> [u64; 256] {
    let mut counts = [0; 256];
    for byte in data {
        counts[usize::from(*byte)] += 1;
    }
    counts
}

fn entropy(counts: &[u64], total: usize) -> f64 {
    let share = counts.iter().filter(|count| **count > 0);
    share.fold(0.0, |sum, count| {
        let p = *count as f64 / total as f64;
        sum - p * p.log2()
    })
}

/// How often each byte group appears next to each level of disorder.
fn byte_entropy(data: &[u8], out: &mut Vec<f64>) {
    const WINDOW: usize = 2048;
    const STEP: usize = 1024;
    let mut table = [[0u64; 16]; 16];
    let mut add = |block: &[u8]| {
        let mut counts = [0u64; 16];
        for byte in block {
            counts[usize::from(byte >> 4)] += 1;
        }
        let sum = counts
            .iter()
            .filter(|count| **count > 0)
            .fold(0.0, |sum, count| {
                let p = *count as f32 / WINDOW as f32;
                sum - p * p.log2()
            });
        let row = &mut table[((sum * 2.0 * 2.0) as usize).min(15)];
        for (total, count) in row.iter_mut().zip(counts) {
            *total += count;
        }
    };
    if data.len() < WINDOW {
        add(data);
    } else {
        data.windows(WINDOW).step_by(STEP).for_each(&mut add);
    }
    let total: u64 = table.iter().flatten().sum();
    out.extend(
        table
            .iter()
            .flatten()
            .map(|count| *count as f64 / total.max(1) as f64),
    );
}

fn patterns() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        RegexSetBuilder::new(PATTERNS)
            .unicode(false)
            .build()
            .expect("the built-in patterns are valid")
    })
}

fn strings(data: &[u8], out: &mut Vec<f64>) {
    let mut printable = [0u64; 96];
    let mut hits = vec![0u64; PATTERNS.len()];
    let mut found = 0u64;
    let runs = data.split(|byte| !(0x20..=0x7f).contains(byte));
    for text in runs.filter(|text| text.len() >= 5) {
        found += 1;
        for byte in text {
            printable[usize::from(byte - 0x20)] += 1;
        }
        for pattern in patterns().matches(text) {
            hits[pattern] += 1;
        }
    }
    let total: u64 = printable.iter().sum();
    out.extend([
        found as f64,
        total as f64 / found.max(1) as f64,
        total as f64,
    ]);
    out.extend(
        printable
            .iter()
            .map(|count| *count as f64 / total.max(1) as f64),
    );
    out.push(entropy(&printable, total as usize));
    out.extend(hits.iter().map(|count| *count as f64));
}

fn category(table: &[(u16, u8)], value: u16) -> f64 {
    let found = table.iter().find(|(known, _)| *known == value);
    found.map_or(0.0, |(_, category)| f64::from(*category))
}

fn header(data: &[u8], pe: &Pe<'_>, out: &mut Vec<f64>) -> Option<()> {
    let optional = &pe.optional;
    let [os_major, os_minor, image_major, image_minor, sub_major, sub_minor] = optional.versions;
    out.extend([
        f64::from(pe.timestamp),
        f64::from(pe.section_count),
        f64::from(pe.symbol_count),
        f64::from(pe.optional_size),
        f64::from(pe.symbol_table),
        category(MACHINES, pe.machine),
        category(SUBSYSTEMS, optional.subsystem),
        f64::from(image_major),
        f64::from(image_minor),
        f64::from(optional.linker[0]),
        f64::from(optional.linker[1]),
        f64::from(os_major),
        f64::from(os_minor),
        f64::from(sub_major),
        f64::from(sub_minor),
        f64::from(optional.size_of_code),
        f64::from(optional.size_of_headers),
        f64::from(optional.size_of_image),
        f64::from(optional.size_of_initialized),
        f64::from(optional.size_of_uninitialized),
    ]);
    out.extend(optional.memory.iter().map(|size| *size as f64));
    out.extend([
        f64::from(optional.entry_point),
        f64::from(optional.base_of_code),
        optional.image_base as f64,
        f64::from(optional.section_alignment),
        f64::from(optional.checksum),
        f64::from(optional.directory_count),
    ]);
    let set = |value: u16, flag: &u16| f64::from(u8::from(value & flag != 0));
    out.extend(IMAGE_FLAGS.iter().map(|flag| set(pe.characteristics, flag)));
    out.extend(
        DLL_FLAGS
            .iter()
            .map(|flag| set(optional.dll_characteristics, flag)),
    );
    // DOS header: 14 leading fields, then three after the reserved block.
    for index in 0..14 {
        out.push(f64::from(u16_at(data, index * 2)?));
    }
    out.push(f64::from(u16_at(data, 36)?));
    out.push(f64::from(u16_at(data, 38)?));
    out.push(f64::from(u32_at(data, 60)?));
    Some(())
}

fn sections(data: &[u8], pe: &Pe<'_>, out: &mut Vec<f64>) {
    let size = data.len() as f64;
    let overlay = pe.overlay().unwrap_or_default();
    let overlay_entropy = entropy(&byte_counts(overlay), overlay.len());
    let overlay_ratio = overlay.len() as f64 / size;
    let list = &pe.sections;
    let entropies: Vec<f64> = list
        .iter()
        .map(|section| entropy(&byte_counts(section.data), section.data.len()))
        .collect();
    let count = |test: &dyn Fn(&super::pe::Section<'_>) -> bool| {
        list.iter().filter(|section| test(section)).count() as f64
    };
    out.extend([
        list.len() as f64,
        count(&|section| section.raw_size == 0),
        count(&|section| section.name.is_empty()),
        count(&|section| section.characteristics & 0x6000_0000 == 0x6000_0000),
        count(&|section| section.characteristics & 0x8000_0000 != 0),
    ]);
    let mut range = |values: &mut dyn Iterator<Item = f64>| {
        let (low, high) = values.fold((0.0f64, 0.0f64), |(low, high), value| {
            (low.min(value), high.max(value))
        });
        out.extend([high, low]);
    };
    range(&mut entropies.iter().copied().chain([overlay_entropy]));
    let raw = |section: &super::pe::Section<'_>| f64::from(section.raw_size);
    range(
        &mut list
            .iter()
            .map(|section| raw(section) / size)
            .chain([overlay_ratio]),
    );
    range(
        &mut list
            .iter()
            .map(|section| raw(section) / f64::from(section.virtual_size.max(1))),
    );

    let mut sizes = Hashed::<50>::signed();
    let mut virtual_sizes = Hashed::<50>::signed();
    let mut disorder = Hashed::<50>::signed();
    let mut flags = Hashed::<50>::signed();
    for (section, entropy) in list.iter().zip(&entropies) {
        sizes.add(&section.name, raw(section));
        virtual_sizes.add(&section.name, section.virtual_size.into());
        disorder.add(&section.name, *entropy);
        for (name, flag) in SECTION_FLAGS {
            if section.characteristics & flag != 0 {
                flags.add(&format!("{}:{name}", section.name), 1.0);
            }
        }
    }
    let mut entry = Hashed::<10>::signed();
    entry.add(pe.entry_section(), 1.0);
    out.extend(sizes.values);
    out.extend(virtual_sizes.values);
    out.extend(disorder.values);
    out.extend(flags.values);
    out.extend(entry.values);
    out.extend([overlay.len() as f64, overlay_ratio, overlay_entropy]);
}

fn imports(pe: &Pe<'_>, out: &mut Vec<f64>) {
    let mut names = BTreeSet::new();
    let mut libraries = Hashed::<256>::unsigned();
    let mut functions = Hashed::<1024>::unsigned();
    let mut total = 0;
    for (library, list) in pe.imports() {
        let library = library.to_lowercase();
        for function in &list {
            functions.add(&format!("{library}:{function}"), 1.0);
        }
        total += list.len();
        names.insert(library);
    }
    for name in &names {
        libraries.add(name, 1.0);
    }
    out.extend([total as f64, names.len() as f64]);
    out.extend(libraries.values);
    out.extend(functions.values);
}

fn directories(pe: &Pe<'_>, out: &mut Vec<f64>) {
    // The training data leaves out the last directory of every file.
    let known = pe.directories.len().saturating_sub(1);
    let missing = std::iter::repeat(&(0, 0));
    for (address, size) in pe.directories[..known].iter().chain(missing).take(16) {
        out.extend([f64::from(*size), f64::from(*address)]);
    }
    out.extend([0.0; SKIPPED_FLAGS]);
}

fn rich_header(pe: &Pe<'_>, out: &mut Vec<f64>) {
    let records = pe.rich_header();
    let mut hashed = Hashed::<32>::signed();
    for (id, count) in &records {
        hashed.add(&id.to_string(), f64::from(*count));
    }
    out.push(records.len() as f64);
    out.extend(hashed.values);
}

/// Folds named values into a fixed number of slots, like scikit-learn's hasher.
struct Hashed<const N: usize> {
    values: [f64; N],
    signed: bool,
}

impl<const N: usize> Hashed<N> {
    fn signed() -> Self {
        Self {
            values: [0.0; N],
            signed: true,
        }
    }

    fn unsigned() -> Self {
        Self {
            values: [0.0; N],
            signed: false,
        }
    }

    fn add(&mut self, name: &str, value: f64) {
        let hash = murmur3(name.as_bytes()) as i32;
        let slot = if hash == i32::MIN {
            (i32::MAX as usize - (N - 1)) % N
        } else {
            hash.unsigned_abs() as usize % N
        };
        self.values[slot] += if self.signed && hash < 0 {
            -value
        } else {
            value
        };
    }
}

fn murmur3(data: &[u8]) -> u32 {
    let mix = |word: u32| {
        word.wrapping_mul(0xcc9e_2d51)
            .rotate_left(15)
            .wrapping_mul(0x1b87_3593)
    };
    let mut hash = 0u32;
    let (words, rest) = data.as_chunks::<4>();
    for word in words {
        hash ^= mix(u32::from_le_bytes(*word));
        hash = hash
            .rotate_left(13)
            .wrapping_mul(5)
            .wrapping_add(0xe654_6b64);
    }
    if !rest.is_empty() {
        let word = rest
            .iter()
            .rev()
            .fold(0, |word, byte| word << 8 | u32::from(*byte));
        hash ^= mix(word);
    }
    hash ^= data.len() as u32;
    hash = (hash ^ hash >> 16).wrapping_mul(0x85eb_ca6b);
    hash = (hash ^ hash >> 13).wrapping_mul(0xc2b2_ae35);
    hash ^ hash >> 16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_matches_the_training_code() {
        // Values from sklearn.utils.murmurhash3_32 with seed 0.
        assert_eq!(murmur3(b""), 0);
        assert_eq!(murmur3(b"kernel32.dll"), 0x30884675);
        assert_eq!(murmur3(b".text"), 0x82f3c2a3);
    }
}
