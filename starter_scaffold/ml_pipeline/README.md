# Tier 1 ML pipeline

This folder is about the behavior model, which does not ship yet. The model that
ships scores program files: see [file_model](file_model/README.md).

Zero-skew 20-feature extraction, LightGBM + Isolation Forest training, and ONNX export.
All steps are offline. Do not download Mordor datasets at runtime; copy JSONL onto disk first.

## Feature contract

- Schema: `schemas/tier1_feature_vector.schema.json` (indices 0..19)
- Shared fixtures: `schemas/tier1_feature_fixtures.json`
- Python extractor: `features.py`
- Rust extractor: `crates/inference/src/features.rs`

```bash
cd starter_scaffold/ml_pipeline
python3 -m pytest -q tests
python3 generate_fixtures.py   # only when the extractor contract changes
```

## Online / developer build (this Linux VM)

```bash
python3 -m pip install -r requirements.txt
python3 train_tier1_onnx.py --dataset testdata --samples 8000
# writes tier1_classifier.onnx (< 15 MB), tier1_anomaly.onnx, tier1_model_sidecar.json

cd ..
cargo test -p inference
cargo test --workspace
```

`ort` 2.0.0-rc.10 is pinned with `load-dynamic`, so `cargo test -p inference` compiles without
downloading ONNX Runtime. To run the ONNX scoring test, point `ORT_DYLIB_PATH` at a local CPU
runtime that matches ONNX Runtime 1.22.x:

```bash
export ORT_DYLIB_PATH=/path/to/libonnxruntime.so
cargo test -p inference
```

If the model or runtime is absent, extractor/fallback tests still run and the ONNX end-to-end
test skips instead of failing the crate build.

## Offline build

1. Vendor Python wheels and install with `pip install --no-index --find-links <wheelhouse> -r requirements.txt`.
2. Train on a machine that already has the wheels; copy `tier1_classifier.onnx` next to the service.
3. Copy a CPU ONNX Runtime 1.22.x library onto the machine and set `ORT_DYLIB_PATH`.
   The inference crate uses `ort` `load-dynamic` and does not download the runtime at build time.
4. If the ONNX model or runtime is missing, `Tier1Scorer::load_default()` uses the deterministic
   heuristic fallback and `cargo test -p inference` still passes. The 1,000-vector ONNX latency
   test runs only when both `tier1_classifier.onnx` and the runtime library are present.

## Mordor / OTRF JSONL

```bash
python3 train_tier1_onnx.py --dataset /path/to/mordor-jsonl --samples 8000
```

Labeled rows (`label` / `is_malicious`) are extracted with the same 20-feature contract and mixed
with synthetic windows. Unlabeled JSONL is ignored.

## Verify the service classifier with synthetic inputs

The default service scorer loads only the LightGBM classifier. The explicit
`Tier1Scorer::from_model_path` diagnostic API also tries the sibling Isolation
Forest. Both use sequential CPU sessions with one intra-op and one inter-op
thread. The scorer requests telemetry off before opening any session. If another
component already owns the runtime environment, default selection falls back to
heuristics because the service cannot confirm that policy.

From `starter_scaffold`, use a clean test directory outside the checkout and
a local CPU ONNX Runtime 1.22.x library. The example assumes Python dependencies
and Rust crates are already available. Keep the generated test models separate
from installed application files.

```bash
fixture_dir=$(mktemp -d)
python3 ml_pipeline/train_tier1_onnx.py --samples 8000 --output-dir "$fixture_dir"
export TIER1_ONNX_PATH="$fixture_dir/tier1_classifier.onnx"
export ORT_DYLIB_PATH=/absolute/path/to/libonnxruntime.so.1.22.1
cargo test --locked --offline -p inference --test tier1_runtime_policy -- --ignored
cargo test --locked --offline -p inference --release --test tier1_latency_budget -- --include-ignored --test-threads=1 --nocapture
cargo test --locked --offline -p service --test pipeline_containment onnx_score_survives_restart_on_heuristic_backend -- --ignored
```

On Windows set the two environment variables in the test shell and point
`ORT_DYLIB_PATH` at the local `onnxruntime.dll`. The ONNX latency check requires
a classifier and fails if unavailable. It measures warm feature extraction and
scoring of one repeated synthetic window. Startup, native Windows resource use
and detection quality need separate measurements.

## Do not ship a model trained only on synthetic windows

The synthetic model scores a perfect 1.0 on its own holdout, because the same
code writes the training and the holdout rows. On program starts from real
Windows PCs it flags almost all normal programs:

| Recorded starts (LLNL ACME4) | Flagged |
|---|---|
| Normal, distinct commands | 150,406 of 152,595 |
| Attack, distinct commands | 2,273 of 2,646 |

Run `evaluate_acme.py` on every candidate model before it goes into an
installer. 403 judges behavior with its written rules until a model passes.

### Behavior model trained on real recordings: not good enough yet

Trained on the ACME4 training split, on each command with its folder, its two
parents and the programs started on that PC in the ten minutes before. Tested on the
later split: 85 PC-hours with attacks, and 36 PC-weeks of normal use.

| False alarms per PC-week | Attack hours caught by the rules | Rules and model |
|---|---|---|
| 0.1 | 21 of 85 | 27 of 85 |
| 0.3 | 21 of 85 | 30 of 85 |
| 1 | 21 of 85 | 36 of 85 |

- It caught 74 of 501 attack commands that were not in training, at 0.3 false alarms.
- It does very well on held-back PCs that ran the same attack scripts as the training
  PCs. That does not carry over to other attacks.
- The gain is small for one false alarm every three weeks on every PC, from one lab.
  More kinds of recorded attacks are needed first.
