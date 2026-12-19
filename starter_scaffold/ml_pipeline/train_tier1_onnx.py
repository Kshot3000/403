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

NUM_FEATURES = 20
OUTPUT_ONNX_PATH = "tier1_classifier.onnx"


def generate_synthetic_bootstrap_data(n_samples: int = 20000, seed: int = 42):
    """Generates a realistic synthetic dataset so the pipeline can be tested end-to-end on Day 1."""
    rng = np.random.default_rng(seed)
    n_benign = int(n_samples * 0.85)
    n_mal = n_samples - n_benign

    # Benign baseline distribution
    X_benign = np.zeros((n_benign, NUM_FEATURES), dtype=np.float32)
    X_benign[:, 0] = rng.binomial(1, 0.92, n_benign)          # is_signed
    X_benign[:, 1] = rng.binomial(1, 0.65, n_benign)          # is_microsoft_signed
    X_benign[:, 2] = rng.binomial(1, 0.05, n_benign)          # temp_or_appdata
    X_benign[:, 3] = rng.binomial(1, 0.50, n_benign)          # system32
    X_benign[:, 4] = rng.binomial(1, 0.03, n_benign)          # parent_office_or_browser
    X_benign[:, 5] = rng.binomial(1, 0.04, n_benign)          # child_is_lolbin
    X_benign[:, 6] = rng.uniform(10, 180, n_benign)           # cmdline_length
    X_benign[:, 7] = rng.uniform(2.5, 4.3, n_benign)          # cmdline_entropy
    X_benign[:, 8] = rng.binomial(1, 0.002, n_benign)         # encoded_cmd
    X_benign[:, 9] = rng.binomial(1, 0.02, n_benign)          # hidden_window
    X_benign[:, 10] = rng.binomial(1, 0.03, n_benign)         # url_in_cmdline
    X_benign[:, 11] = rng.integers(1, 5, n_benign)            # lineage_depth
    X_benign[:, 12] = rng.binomial(1, 0.90, n_benign)         # seen_in_7day_baseline
    X_benign[:, 13] = rng.poisson(0.5, n_benign)              # child_spawn_rate_60s
    X_benign[:, 14] = rng.poisson(3.0, n_benign)              # files_modified_60s
    X_benign[:, 15] = rng.poisson(0.2, n_benign)              # files_renamed_60s
    X_benign[:, 16] = rng.uniform(2.0, 5.8, n_benign)         # avg_file_entropy
    X_benign[:, 17] = rng.poisson(1.5, n_benign)              # unique_external_ips
    X_benign[:, 18] = rng.binomial(1, 0.88, n_benign)         # domain_seen_in_baseline
    X_benign[:, 19] = rng.choice([2, 3, 4], n_benign)         # integrity_level

    # Malicious distribution (LOLBin abuse, droppers in %TEMP%, ransomware bursts)
    X_mal = np.zeros((n_mal, NUM_FEATURES), dtype=np.float32)
    X_mal[:, 0] = rng.binomial(1, 0.25, n_mal)
    X_mal[:, 1] = rng.binomial(1, 0.20, n_mal)
    X_mal[:, 2] = rng.binomial(1, 0.70, n_mal)
    X_mal[:, 3] = rng.binomial(1, 0.20, n_mal)
    X_mal[:, 4] = rng.binomial(1, 0.45, n_mal)
    X_mal[:, 5] = rng.binomial(1, 0.65, n_mal)
    X_mal[:, 6] = rng.uniform(120, 1800, n_mal)
    X_mal[:, 7] = rng.uniform(4.4, 6.2, n_mal)
    X_mal[:, 8] = rng.binomial(1, 0.50, n_mal)
    X_mal[:, 9] = rng.binomial(1, 0.60, n_mal)
    X_mal[:, 10] = rng.binomial(1, 0.40, n_mal)
    X_mal[:, 11] = rng.integers(3, 9, n_mal)
    X_mal[:, 12] = rng.binomial(1, 0.05, n_mal)
    X_mal[:, 13] = rng.poisson(4.0, n_mal)
    X_mal[:, 14] = rng.uniform(0, 180, n_mal)
    X_mal[:, 15] = rng.uniform(0, 120, n_mal)
    X_mal[:, 16] = rng.uniform(5.5, 7.95, n_mal)
    X_mal[:, 17] = rng.poisson(5.0, n_mal)
    X_mal[:, 18] = rng.binomial(1, 0.08, n_mal)
    X_mal[:, 19] = rng.choice([2, 3, 4], n_mal)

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
    print("ROC-AUC:", round(roc_auc_score(y_test, probs), 5))
    print(classification_report(y_test, preds, target_names=["benign", "malicious"]))

    # Export to ONNX
    initial_types = [("float_input", FloatTensorType([None, NUM_FEATURES]))]
    onnx_model = onnxmltools.convert_lightgbm(
        model, initial_types=initial_types, target_opset=15
    )
    onnxmltools.utils.save_model(onnx_model, OUTPUT_ONNX_PATH)
    print(f"Saved ONNX model to {OUTPUT_ONNX_PATH}")

    # Benchmark CPU latency via ONNX Runtime
    sess = ort.InferenceSession(OUTPUT_ONNX_PATH, providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    sample = X_test[:1]

    # Warmup
    for _ in range(50):
        sess.run(None, {input_name: sample})

    n_runs = 1000
    t0 = time.perf_counter()
    for _ in range(n_runs):
        sess.run(None, {input_name: sample})
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"Avg single-event CPU inference latency: {elapsed_ms / n_runs:.4f} ms")


if __name__ == "__main__":
    main()
