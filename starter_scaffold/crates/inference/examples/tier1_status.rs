//! Developer-only local model-load probe; this is not a service status endpoint.
use inference::Tier1Scorer;
use serde::Serialize;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Serialize)]
struct Receipt {
    kind: &'static str,
    tier1_backend: inference::Tier1BackendStatus,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let flag = args.next();
    let path = args.next();
    if args.next().is_some() {
        return usage();
    }
    let scorer = match (flag.as_deref(), path) {
        (Some(flag), Some(path)) if flag == OsStr::new("--model") && !path.is_empty() => {
            Tier1Scorer::load_from_candidates([PathBuf::from(path)])
        }
        (Some(flag), None) if flag == OsStr::new("--heuristic-only") => Tier1Scorer::fallback(),
        _ => return usage(),
    };
    let receipt = Receipt {
        kind: "403.tier1-probe.v1",
        tier1_backend: scorer.backend_status(),
    };
    match serde_json::to_string(&receipt) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("Could not serialize the 403 model-load receipt.");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: tier1_status --model APPROVED_LOCAL_ONNX_PATH | --heuristic-only");
    ExitCode::from(2)
}
