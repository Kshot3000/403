//! The file model: scores how likely a Windows program file is to be harmful.
//!
//! It runs on this PC, needs no network and only reads the file's bytes. It is
//! trained on the public EMBER2024 data, see `ml_pipeline/file_model`.

mod features;
mod inspect;
mod pe;
#[rustfmt::skip]
mod tables;
mod trees;

pub use features::{file_features, FILE_FEATURE_COUNT};
pub use inspect::{inspect, telling_text, FileReport, SectionReport};
pub use trees::TreeModel;

use std::sync::OnceLock;

static PACKED: &[u8] = include_bytes!("file_model.bin");

pub struct FileModel(TreeModel);

impl FileModel {
    /// The model that ships with 403.
    pub fn shared() -> &'static Self {
        static MODEL: OnceLock<FileModel> = OnceLock::new();
        MODEL.get_or_init(|| Self(TreeModel::parse(PACKED).expect("the shipped model is valid")))
    }

    /// Risk from 0 (safe) to 1 (harmful). `None` when this is not a Windows program.
    pub fn score(&self, data: &[u8]) -> Option<f32> {
        self.0.score(&file_features(data)?)
    }

    /// Scores at or above this raise an alert.
    pub fn alert_threshold(&self) -> f32 {
        self.0.alert_threshold()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A small program from setuptools (MIT), and its features from the Python
    // code that made the training data.
    const PROGRAM: &[u8] = include_bytes!("../../testdata/setuptools-cli-32.bin");
    const EXPECTED: &[u8] = include_bytes!("../../testdata/setuptools-cli-32.features");

    #[test]
    fn features_match_the_training_code() {
        let features = file_features(PROGRAM).unwrap();
        let (expected, _) = EXPECTED.as_chunks::<4>();
        assert_eq!(features.len(), expected.len());
        for (index, (ours, theirs)) in features.iter().zip(expected).enumerate() {
            let theirs = f32::from_le_bytes(*theirs);
            assert!(
                (ours - theirs).abs() <= 1e-4 * theirs.abs().max(1.0),
                "feature {index}: {ours} != {theirs}"
            );
        }
    }

    #[test]
    fn an_ordinary_program_stays_below_the_alert_threshold() {
        let model = FileModel::shared();
        assert!(model.score(PROGRAM).unwrap() < model.alert_threshold());
        assert!((0.9..1.0).contains(&model.alert_threshold()));
    }

    #[test]
    fn damaged_programs_never_panic() {
        let model = FileModel::shared();
        for data in [&b""[..], b"MZ", b"not a program", &[0; 4096]] {
            assert!(model.score(data).is_none());
        }
        for end in (0..PROGRAM.len()).step_by(97) {
            let _ = model.score(&PROGRAM[..end]);
        }
        // Flip header and table bytes with a small fixed generator.
        let mut state = 403u32;
        let mut next = |limit: usize| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 8) as usize % limit
        };
        for _ in 0..1500 {
            let mut data = PROGRAM.to_vec();
            for _ in 0..1 + next(6) {
                let at = if next(3) == 0 {
                    next(data.len())
                } else {
                    next(0x400)
                };
                data[at] = [0, 0xff, 0x7f, next(256) as u8][next(4)];
            }
            if let Some(score) = model.score(&data) {
                assert!((0.0..=1.0).contains(&score));
            }
        }
    }
}
