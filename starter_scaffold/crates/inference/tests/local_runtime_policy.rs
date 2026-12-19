//! Run as a separate test binary: ONNX Runtime's environment is process-global.
use inference::tier1_onnx::{ScorerError, Tier1Scorer};

#[test]
fn refuses_an_environment_initialized_outside_403() {
    assert!(ort::init()
        .with_telemetry(false)
        .commit()
        .expect("initialize an existing environment without telemetry"));

    // No model is needed: reject before the loader ever tries to open this path.
    let err = Tier1Scorer::from_model_path("unused-test-model.onnx").unwrap_err();
    assert!(matches!(
        err,
        ScorerError::ModelLoad(ref message)
            if message.contains("initialized outside the 403 local-runtime policy")
    ));
}
