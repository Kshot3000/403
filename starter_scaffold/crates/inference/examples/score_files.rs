//! Prints the shipped file model's verdict and score for each file named on stdin.
//! With `--features`, writes the model's input as raw f32 values instead, to check it against training.
use inference::file_model::{file_features, FileModel, FILE_FEATURE_COUNT};
use std::io::{BufRead, Write};

fn main() -> std::io::Result<()> {
    let raw = std::env::args().any(|argument| argument == "--features");
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for path in std::io::stdin().lock().lines() {
        let path = path?;
        let data = std::fs::read(&path).unwrap_or_default();
        if raw {
            let missing = || vec![f32::NAN; FILE_FEATURE_COUNT];
            for value in file_features(&data).unwrap_or_else(missing) {
                out.write_all(&value.to_le_bytes())?;
            }
        } else if let Some(score) = FileModel::shared().score(&data) {
            let alert = score >= FileModel::shared().alert_threshold();
            let verdict = if alert { "ALERT" } else { "ok" };
            writeln!(out, "{verdict}\t{score:.6}\t{path}")?;
        }
    }
    out.flush()
}
