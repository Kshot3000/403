"""
Tier 1 Behavioral Classifier Training & ONNX Export Starter Script.
Agent 2 Task: Replace synthetic generator with real clean-VM + Mordor/Atomic Red Team
telemetry CSVs while preserving the exact 20-feature order in schemas/tier1_feature_vector.schema.json.
"""

import time
import numpy as np
import lightgbm as lgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score
import onnxmltools
from onnxmltools.convert.common.data_types import FloatTensorType
import onnxruntime as ort

from tier1_feature_contract import FEATURE_INDEX, NUM_FEATURES
OUTPUT_ONNX_PATH = "tier1_classifier.onnx"


def generate_synthetic_bootstrap_data(n_samples: int = 20000, seed: int = 42):
    """Generate synthetic rows for pipeline smoke tests, not detector validation."""
    rng = np.random.default_rng(seed)
    n_benign = int(n_samples * 0.85)
    n_mal = n_samples - n_benign

    # Benign baseline distribution
    X_benign = np.zeros((n_benign, NUM_FEATURES), dtype=np.float32)
    X_benign[:, FEATURE_INDEX["is_signed"]] = rng.binomial(1, 0.92, n_benign)          # is_signed
    X_benign[:, FEATURE_INDEX["is_microsoft_signed"]] = rng.binomial(1, 0.65, n_benign)          # is_microsoft_signed
    X_benign[:, FEATURE_INDEX["is_running_from_temp_or_appdata"]] = rng.binomial(1, 0.05, n_benign)          # temp_or_appdata
    X_benign[:, FEATURE_INDEX["is_running_from_system32"]] = rng.binomial(1, 0.50, n_benign)          # system32
    X_benign[:, FEATURE_INDEX["parent_is_office_or_browser"]] = rng.binomial(1, 0.03, n_benign)          # parent_office_or_browser
    X_benign[:, FEATURE_INDEX["child_is_lolbin"]] = rng.binomial(1, 0.04, n_benign)          # child_is_lolbin
    X_benign[:, FEATURE_INDEX["cmdline_length"]] = rng.uniform(10, 180, n_benign)           # cmdline_length
    X_benign[:, FEATURE_INDEX["cmdline_shannon_entropy"]] = rng.uniform(2.5, 4.3, n_benign)          # cmdline_entropy
    X_benign[:, FEATURE_INDEX["has_encoded_command_flag"]] = rng.binomial(1, 0.002, n_benign)         # encoded_cmd
    X_benign[:, FEATURE_INDEX["has_hidden_window_flag"]] = rng.binomial(1, 0.02, n_benign)          # hidden_window
    X_benign[:, FEATURE_INDEX["has_url_in_cmdline"]] = rng.binomial(1, 0.03, n_benign)         # url_in_cmdline
    X_benign[:, FEATURE_INDEX["lineage_depth"]] = rng.integers(1, 5, n_benign)            # lineage_depth
    X_benign[:, FEATURE_INDEX["seen_in_7day_baseline"]] = rng.binomial(1, 0.90, n_benign)         # seen_in_7day_baseline
    X_benign[:, FEATURE_INDEX["child_spawn_rate_60s"]] = rng.poisson(0.5, n_benign)              # child_spawn_rate_60s
    X_benign[:, FEATURE_INDEX["files_modified_60s"]] = rng.poisson(3.0, n_benign)              # files_modified_60s
    X_benign[:, FEATURE_INDEX["files_renamed_60s"]] = rng.poisson(0.2, n_benign)              # files_renamed_60s
    X_benign[:, FEATURE_INDEX["avg_written_file_entropy"]] = rng.uniform(2.0, 5.8, n_benign)         # avg_file_entropy
    X_benign[:, FEATURE_INDEX["unique_external_ips_60s"]] = rng.poisson(1.5, n_benign)              # unique_external_ips
    X_benign[:, FEATURE_INDEX["domain_seen_in_baseline"]] = rng.binomial(1, 0.88, n_benign)         # domain_seen_in_baseline
    X_benign[:, FEATURE_INDEX["integrity_level_numeric"]] = rng.choice([2, 3, 4], n_benign)         # integrity_level

    # Malicious distribution (LOLBin abuse, droppers in %TEMP%, ransomware bursts)
    X_mal = np.zeros((n_mal, NUM_FEATURES), dtype=np.float32)
    X_mal[:, FEATURE_INDEX["is_signed"]] = rng.binomial(1, 0.25, n_mal)
    X_mal[:, FEATURE_INDEX["is_microsoft_signed"]] = rng.binomial(1, 0.20, n_mal)
    X_mal[:, FEATURE_INDEX["is_running_from_temp_or_appdata"]] = rng.binomial(1, 0.70, n_mal)
    X_mal[:, FEATURE_INDEX["is_running_from_system32"]] = rng.binomial(1, 0.20, n_mal)
    X_mal[:, FEATURE_INDEX["parent_is_office_or_browser"]] = rng.binomial(1, 0.45, n_mal)
    X_mal[:, FEATURE_INDEX["child_is_lolbin"]] = rng.binomial(1, 0.65, n_mal)
    X_mal[:, FEATURE_INDEX["cmdline_length"]] = rng.uniform(120, 1800, n_mal)
    X_mal[:, FEATURE_INDEX["cmdline_shannon_entropy"]] = rng.uniform(4.4, 6.2, n_mal)
    X_mal[:, FEATURE_INDEX["has_encoded_command_flag"]] = rng.binomial(1, 0.50, n_mal)
    X_mal[:, FEATURE_INDEX["has_hidden_window_flag"]] = rng.binomial(1, 0.60, n_mal)
    X_mal[:, FEATURE_INDEX["has_url_in_cmdline"]] = rng.binomial(1, 0.40, n_mal)
    X_mal[:, FEATURE_INDEX["lineage_depth"]] = rng.integers(3, 9, n_mal)
    X_mal[:, FEATURE_INDEX["seen_in_7day_baseline"]] = rng.binomial(1, 0.05, n_mal)
    X_mal[:, FEATURE_INDEX["child_spawn_rate_60s"]] = rng.poisson(4.0, n_mal)
    X_mal[:, FEATURE_INDEX["files_modified_60s"]] = rng.uniform(0, 180, n_mal)
    X_mal[:, FEATURE_INDEX["files_renamed_60s"]] = rng.uniform(0, 120, n_mal)
    X_mal[:, FEATURE_INDEX["avg_written_file_entropy"]] = rng.uniform(5.5, 7.95, n_mal)
    X_mal[:, FEATURE_INDEX["unique_external_ips_60s"]] = rng.poisson(5.0, n_mal)
    X_mal[:, FEATURE_INDEX["domain_seen_in_baseline"]] = rng.binomial(1, 0.08, n_mal)
    X_mal[:, FEATURE_INDEX["integrity_level_numeric"]] = rng.choice([2, 3, 4], n_mal)

    X = np.vstack([X_benign, X_mal])
    y = np.concatenate([np.zeros(n_benign, dtype=np.int32), np.ones(n_mal, dtype=np.int32)])
    return X, y


def main():
    X, y = generate_synthetic_bootstrap_data()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = lgb.LGBMClassifier(
        n_estimators=150,
        max_depth=6,
        num_leaves=31,
        learning_rate=0.05,
        class_weight="balanced",
        random_state=42,
        verbose=-1,
    )
    model.fit(X_train, y_train)

    probs = model.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.65).astype(int)
    print("Synthetic smoke ROC-AUC (not Windows detection evidence):", round(roc_auc_score(y_test, probs), 5))
    print(classification_report(y_test, preds, target_names=["benign", "malicious"]))

    # Export to ONNX
    initial_types = [("float_input", FloatTensorType([None, NUM_FEATURES]))]
    onnx_model = onnxmltools.convert_lightgbm(
        model, initial_types=initial_types, target_opset=15
    )
    onnxmltools.utils.save_model(onnx_model, OUTPUT_ONNX_PATH)
    print(f"Saved ONNX model to {OUTPUT_ONNX_PATH}")

    # Exercise the same CPU runtime used by the intended Windows service.
    ort.disable_telemetry_events()
    sess = ort.InferenceSession(OUTPUT_ONNX_PATH, providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    sample = X_test[:1]

    # Validate exported probabilities on the held-out synthetic rows.
    score_rows = sess.run(["probabilities"], {input_name: X_test})[0]
    exported_probs = np.asarray([row[1] for row in score_rows], dtype=np.float64)
    np.testing.assert_allclose(exported_probs, probs, rtol=1e-5, atol=1e-6)
    print(f"ONNX and LightGBM probability parity: {len(X_test)} synthetic rows")

    for _ in range(50):
        sess.run(None, {input_name: sample})
    durations_ms = []
    for _ in range(1000):
        start = time.perf_counter_ns()
        sess.run(None, {input_name: sample})
        durations_ms.append((time.perf_counter_ns() - start) / 1_000_000)
    print(f"Local synthetic CPU inference p99: {np.percentile(durations_ms, 99):.4f} ms")


if __name__ == "__main__":
    main()
