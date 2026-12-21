//! ORT environment ownership is process-wide. Keep this test isolated.
use inference::{Tier1BackendStatus, Tier1Scorer};
use std::path::PathBuf;

#[test]
#[ignore = "requires approved local ORT_DYLIB_PATH and synthetic TIER1_ONNX_PATH"]
fn a_foreign_environment_yields_a_path_free_fallback_receipt() {
    let model = PathBuf::from(std::env::var_os("TIER1_ONNX_PATH").unwrap());
    let runtime = std::env::var("ORT_DYLIB_PATH").unwrap();
    assert!(model.is_file());
    assert!(std::path::Path::new(&runtime).is_file());
    assert!(ort::init().with_telemetry(false).commit().unwrap());

    let scorer = Tier1Scorer::load_from_candidates([model]);
    assert_eq!(
        scorer.backend_status(),
        Tier1BackendStatus::FallbackModelUnavailable
    );
    assert_eq!(
        format!("{scorer:?}"),
        "Tier1Scorer { backend: FallbackModelUnavailable }"
    );
}
