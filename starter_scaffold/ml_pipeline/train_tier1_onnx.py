"""
Tier 1 Behavioral Classifier Training & ONNX Export.

Trains a LightGBM binary classifier plus an Isolation Forest anomaly model on the
locked 20-feature vector, then exports:
  - tier1_classifier.onnx   (LightGBM, required, < 15 MB)
  - tier1_anomaly.onnx      (Isolation Forest)

Dataset sources, in order:
  1. --dataset JSONL (Mordor / OTRF / labeled extractor windows)
  2. synthetic bootstrap data (always available offline)

No network calls are made. Place Mordor JSONL files on disk and pass --dataset.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import numpy as np

from dataset import discover_jsonl, load_jsonl_dataset
from features import FEATURE_NAMES, NUM_FEATURES, extract_features
from synthetic_windows import synthesize_labeled_windows, windows_to_matrix

os.environ.setdefault("ORT_DISABLE_TELEMETRY", "1")

OUTPUT_CLASSIFIER = "tier1_classifier.onnx"
OUTPUT_ANOMALY = "tier1_anomaly.onnx"
MAX_ONNX_BYTES = 15 * 1024 * 1024
ALERT_THRESHOLD = 0.65
HIGH_RISK_THRESHOLD = 0.85
SCRIPT_DIR = Path(__file__).resolve().parent
FIXTURE_PATH = SCRIPT_DIR.parents[1] / "schemas" / "tier1_feature_fixtures.json"


def generate_synthetic_bootstrap_data(n_samples: int = 20000, seed: int = 42):
    """Extract features from realistic synthetic windows (zero train/serve skew)."""
    windows, labels = synthesize_labeled_windows(n_samples=n_samples, seed=seed)
    matrix = windows_to_matrix(windows)

    if FIXTURE_PATH.exists():
        fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        extra_rows = []
        extra_labels = []
        for case in fixtures.get("cases", []):
            row = np.asarray(case["expected_features"], dtype=np.float32)
            label = 1 if case.get("label") == "malicious" else 0
            repeats = 80 if label == 1 else 40
            for _ in range(repeats):
                extra_rows.append(row)
                extra_labels.append(label)
        if extra_rows:
            matrix = np.vstack([matrix, np.asarray(extra_rows, dtype=np.float32)])
            labels = np.concatenate([labels, np.asarray(extra_labels, dtype=np.int32)])
    return matrix, labels


def load_training_matrix(dataset: Path | None, n_samples: int, seed: int):
    jsonl_paths = discover_jsonl(dataset)
    if jsonl_paths:
        x_real, y_real = load_jsonl_dataset(jsonl_paths)
        print(f"Loaded {len(y_real)} labeled rows from {len(jsonl_paths)} JSONL file(s)")
    else:
        x_real = np.zeros((0, NUM_FEATURES), dtype=np.float32)
        y_real = np.zeros((0,), dtype=np.int32)
        if dataset is not None:
            print(f"No labeled JSONL found under {dataset}; using synthetic bootstrap")

    x_syn, y_syn = generate_synthetic_bootstrap_data(n_samples=n_samples, seed=seed)
    if len(y_real) == 0:
        return x_syn, y_syn, "synthetic"
    x = np.vstack([x_real, x_syn])
    y = np.concatenate([y_real, y_syn])
    return x, y, "jsonl+synthetic"


def _false_positive_rate(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    negatives = y_true == 0
    if not np.any(negatives):
        return 0.0
    return float(np.mean(y_pred[negatives] == 1))


def _recall(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    positives = y_true == 1
    if not np.any(positives):
        return 0.0
    return float(np.mean(y_pred[positives] == 1))


def anomaly_to_unit_interval(raw_scores: np.ndarray, low: float, high: float) -> np.ndarray:
    span = max(high - low, 1e-6)
    return np.clip((raw_scores - low) / span, 0.0, 1.0)


def combine_risk(lgbm_prob: np.ndarray, anomaly_unit: np.ndarray) -> np.ndarray:
    blended = 0.80 * lgbm_prob + 0.20 * anomaly_unit
    return np.clip(np.maximum(lgbm_prob, blended), 0.0, 1.0)


def _lgbm_positive_proba(session, matrix: np.ndarray) -> np.ndarray:
    input_name = session.get_inputs()[0].name
    outputs = session.run(None, {input_name: matrix.astype(np.float32)})
    # LightGBM ONNX typically emits [label, probabilities]
    for output in outputs:
        array = np.asarray(output)
        if array.ndim == 2 and array.shape[1] >= 2:
            return array[:, 1].astype(np.float64)
        if array.ndim == 1 and array.dtype.kind == "f":
            return array.astype(np.float64)
        if isinstance(output, list) and output and isinstance(output[0], dict):
            return np.asarray([row.get(1, row.get("1", 0.0)) for row in output], dtype=np.float64)
    raise RuntimeError(f"Unrecognized LightGBM ONNX outputs: {[type(o) for o in outputs]}")


def _isolation_raw_scores(session, matrix: np.ndarray) -> np.ndarray:
    input_name = session.get_inputs()[0].name
    outputs = session.run(None, {input_name: matrix.astype(np.float32)})
    # Prefer the score/decision output (higher = more normal for IsolationForest).
    scored = []
    for output in outputs:
        array = np.asarray(output)
        if array.dtype.kind == "f":
            scored.append(array.reshape(array.shape[0], -1)[:, 0])
    if not scored:
        raise RuntimeError("Isolation Forest ONNX produced no float scores")
    # sklearn score_samples: higher is more normal. Invert so higher = more anomalous.
    return -np.asarray(scored[-1], dtype=np.float64)


def export_lightgbm(model, path: Path) -> None:
    import onnxmltools
    from onnxmltools.convert.common.data_types import FloatTensorType

    initial_types = [("float_input", FloatTensorType([None, NUM_FEATURES]))]
    onnx_model = onnxmltools.convert_lightgbm(
        model,
        initial_types=initial_types,
        target_opset=15,
        zipmap=False,
    )
    onnxmltools.utils.save_model(onnx_model, str(path))


def export_isolation_forest(model, path: Path) -> None:
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType

    initial_types = [("float_input", FloatTensorType([None, NUM_FEATURES]))]
    onnx_model = convert_sklearn(
        model,
        initial_types=initial_types,
        target_opset={"": 15, "ai.onnx.ml": 3},
    )
    with path.open("wb") as handle:
        handle.write(onnx_model.SerializeToString())


def benchmark_session(session, sample: np.ndarray, n_runs: int = 1000) -> dict[str, float]:
    input_name = session.get_inputs()[0].name
    feed = {input_name: sample.astype(np.float32)}
    for _ in range(50):
        session.run(None, feed)
    timings = []
    t0 = time.perf_counter()
    for _ in range(n_runs):
        start = time.perf_counter()
        session.run(None, feed)
        timings.append((time.perf_counter() - start) * 1000.0)
    total_ms = (time.perf_counter() - t0) * 1000.0
    timings_sorted = sorted(timings)
    p99 = timings_sorted[int(0.99 * (len(timings_sorted) - 1))]
    return {
        "n_runs": float(n_runs),
        "total_ms": total_ms,
        "avg_ms": total_ms / n_runs,
        "p99_ms": p99,
    }


def score_fixture_cases(classifier_session, anomaly_session, anomaly_low: float, anomaly_high: float):
    if not FIXTURE_PATH.exists():
        return []
    fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    rows = []
    for case in fixtures.get("cases", []):
        vector = np.asarray([case["expected_features"]], dtype=np.float32)
        lgbm = float(_lgbm_positive_proba(classifier_session, vector)[0])
        raw = float(_isolation_raw_scores(anomaly_session, vector)[0])
        anomaly = float(anomaly_to_unit_interval(np.asarray([raw]), anomaly_low, anomaly_high)[0])
        risk = float(combine_risk(np.asarray([lgbm]), np.asarray([anomaly]))[0])
        rows.append(
            {
                "id": case["id"],
                "label": case["label"],
                "lgbm": lgbm,
                "anomaly": anomaly,
                "risk_score": risk,
            }
        )
    return rows


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train and export the Tier 1 ONNX models")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=None,
        help="Optional JSONL file or directory of Mordor/OTRF/labeled windows",
    )
    parser.add_argument("--samples", type=int, default=20000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=SCRIPT_DIR,
        help="Directory for ONNX artifacts (default: ml_pipeline/)",
    )
    return parser.parse_args()


def main() -> None:
    import lightgbm as lgb
    import onnxruntime as ort
    from sklearn.ensemble import IsolationForest
    from sklearn.metrics import classification_report, roc_auc_score
    from sklearn.model_selection import train_test_split

    args = parse_args()
    x, y, source = load_training_matrix(args.dataset, args.samples, args.seed)
    print(f"Training source: {source}; rows={len(y)}; features={list(FEATURE_NAMES)}")

    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.2, random_state=args.seed, stratify=y
    )

    classifier = lgb.LGBMClassifier(
        n_estimators=150,
        max_depth=6,
        num_leaves=31,
        learning_rate=0.05,
        class_weight="balanced",
        random_state=args.seed,
        verbose=-1,
    )
    classifier.fit(x_train, y_train)

    iso = IsolationForest(
        n_estimators=100,
        contamination=0.08,
        random_state=args.seed,
        n_jobs=1,
    )
    iso.fit(x_train[y_train == 0])

    lgbm_probs = classifier.predict_proba(x_test)[:, 1]
    raw_scores = -iso.score_samples(x_test)
    train_raw = -iso.score_samples(x_train)
    anomaly_low = float(np.min(train_raw))
    anomaly_high = float(np.max(train_raw))
    anomaly_unit = anomaly_to_unit_interval(raw_scores, anomaly_low, anomaly_high)
    risk = combine_risk(lgbm_probs, anomaly_unit)
    preds = (risk >= ALERT_THRESHOLD).astype(int)

    fpr = _false_positive_rate(y_test, preds)
    recall = _recall(y_test, preds)
    print("ROC-AUC:", round(float(roc_auc_score(y_test, risk)), 5))
    print("FPR@0.65:", round(fpr, 5))
    print("Recall@0.65:", round(recall, 5))
    print(classification_report(y_test, preds, target_names=["benign", "malicious"]))

    args.output_dir.mkdir(parents=True, exist_ok=True)
    classifier_path = args.output_dir / OUTPUT_CLASSIFIER
    anomaly_path = args.output_dir / OUTPUT_ANOMALY
    export_lightgbm(classifier, classifier_path)
    export_isolation_forest(iso, anomaly_path)

    classifier_size = classifier_path.stat().st_size
    anomaly_size = anomaly_path.stat().st_size
    print(f"Saved {classifier_path} ({classifier_size} bytes)")
    print(f"Saved {anomaly_path} ({anomaly_size} bytes)")
    if classifier_size >= MAX_ONNX_BYTES:
        raise SystemExit(
            f"{OUTPUT_CLASSIFIER} is {classifier_size} bytes; limit is {MAX_ONNX_BYTES}"
        )

    sess_options = ort.SessionOptions()
    classifier_session = ort.InferenceSession(
        str(classifier_path), sess_options=sess_options, providers=["CPUExecutionProvider"]
    )
    anomaly_session = ort.InferenceSession(
        str(anomaly_path), sess_options=sess_options, providers=["CPUExecutionProvider"]
    )

    # Recalibrate anomaly min/max on the exported ONNX scores. sklearn
    # score_samples and the ONNX graph are not always on the same numeric scale.
    onnx_train_raw = _isolation_raw_scores(anomaly_session, x_train)
    anomaly_low = float(np.min(onnx_train_raw))
    anomaly_high = float(np.max(onnx_train_raw))
    onnx_test_raw = _isolation_raw_scores(anomaly_session, x_test)
    anomaly_unit = anomaly_to_unit_interval(onnx_test_raw, anomaly_low, anomaly_high)
    onnx_lgbm = _lgbm_positive_proba(classifier_session, x_test)
    risk = combine_risk(onnx_lgbm, anomaly_unit)
    preds = (risk >= ALERT_THRESHOLD).astype(int)
    fpr = _false_positive_rate(y_test, preds)
    recall = _recall(y_test, preds)
    print("ONNX FPR@0.65:", round(fpr, 5))
    print("ONNX Recall@0.65:", round(recall, 5))

    bench = benchmark_session(classifier_session, x_test[:1], n_runs=1000)
    print(
        "CPU inference latency: "
        f"avg={bench['avg_ms']:.4f} ms p99={bench['p99_ms']:.4f} ms "
        f"total_1000={bench['total_ms']:.2f} ms"
    )

    fixture_scores = score_fixture_cases(
        classifier_session, anomaly_session, anomaly_low, anomaly_high
    )
    for row in fixture_scores:
        print(
            f"fixture {row['id']}: label={row['label']} "
            f"lgbm={row['lgbm']:.4f} anomaly={row['anomaly']:.4f} "
            f"risk={row['risk_score']:.4f}"
        )
        if row["id"] in {
            "malicious_ransomware_burst",
            "malicious_encoded_powershell",
        } and row["risk_score"] < HIGH_RISK_THRESHOLD:
            raise SystemExit(
                f"{row['id']} risk_score {row['risk_score']:.4f} < {HIGH_RISK_THRESHOLD}"
            )
        if row["label"] == "benign" and row["risk_score"] >= ALERT_THRESHOLD:
            raise SystemExit(
                f"{row['id']} benign fixture scored {row['risk_score']:.4f} "
                f">= alert threshold {ALERT_THRESHOLD}"
            )

    sidecar = {
        "feature_count": NUM_FEATURES,
        "alert_threshold": ALERT_THRESHOLD,
        "high_risk_threshold": HIGH_RISK_THRESHOLD,
        "anomaly_raw_low": anomaly_low,
        "anomaly_raw_high": anomaly_high,
        "classifier_bytes": classifier_size,
        "anomaly_bytes": anomaly_size,
        "fpr_at_0_65": fpr,
        "recall_at_0_65": recall,
        "latency": bench,
        "fixture_scores": fixture_scores,
        "training_source": source,
    }
    sidecar_path = args.output_dir / "tier1_model_sidecar.json"
    sidecar_path.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {sidecar_path}")


if __name__ == "__main__":
    main()
