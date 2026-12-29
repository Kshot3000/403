//! Prints the shipped file model's verdict and score for each file named on stdin.
//! With `--features`, writes the model's input as raw f32 values in the order of the
//! names instead, to check it against training. Files over 64 MB are skipped, as in 403.
use inference::file_model::{file_features, FileModel, FILE_FEATURE_COUNT};
use std::io::{Error, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_BYTES: u64 = 64 * 1024 * 1024;

fn read(path: &str) -> Vec<u8> {
    let small = std::fs::metadata(path).is_ok_and(|found| found.len() <= MAX_BYTES);
    if small {
        std::fs::read(path).unwrap_or_default()
    } else {
        Vec::new()
    }
}

fn score(path: &str) -> Result<(), Error> {
    if let Some(score) = FileModel::shared().score(&read(path)) {
        let alert = score >= FileModel::shared().alert_threshold();
        let verdict = if alert { "ALERT" } else { "ok" };
        writeln!(std::io::stdout(), "{verdict}\t{score:.6}\t{path}")?;
    }
    Ok(())
}

fn main() -> Result<(), Error> {
    let paths: Vec<String> = std::io::stdin().lines().collect::<Result<_, _>>()?;
    if std::env::args().any(|argument| argument == "--features") {
        let mut out = std::io::BufWriter::new(std::io::stdout().lock());
        for path in &paths {
            let missing = || vec![f32::NAN; FILE_FEATURE_COUNT];
            for value in file_features(&read(path)).unwrap_or_else(missing) {
                out.write_all(&value.to_le_bytes())?;
            }
        }
        return out.flush();
    }
    let next = AtomicUsize::new(0);
    let work = || {
        while let Some(path) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
            score(path)?;
        }
        Ok(())
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8).map(|_| scope.spawn(work)).collect();
        workers
            .into_iter()
            .try_for_each(|worker| worker.join().expect("a worker panicked"))
    })
}
