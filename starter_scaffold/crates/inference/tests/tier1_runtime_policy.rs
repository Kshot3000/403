//! Keep this test in its own process. ORT environment ownership is process-wide.
use inference::Tier1Scorer;

#[test]
#[ignore = "requires local TIER1_ONNX_PATH and ORT_DYLIB_PATH"]
fn an_existing_runtime_cannot_silently_bypass_local_policy() {
    let model = std::env::var_os("TIER1_ONNX_PATH").expect("set TIER1_ONNX_PATH");
    let runtime = std::env::var("ORT_DYLIB_PATH").expect("set ORT_DYLIB_PATH");
    assert!(std::path::Path::new(&model).is_file());
    assert!(std::path::Path::new(&runtime).is_file());
    // Simulate another component owning ORT without ever enabling telemetry.
    assert!(ort::init_from(runtime)
        .with_telemetry(false)
        .commit()
        .unwrap());
    let error = Tier1Scorer::from_classifier_path(model).unwrap_err();
    assert!(error
        .to_string()
        .contains("offline ONNX initialization unavailable"));
    assert_eq!(
        Tier1Scorer::load_default().backend_name(),
        "heuristic_fallback"
    );
}
