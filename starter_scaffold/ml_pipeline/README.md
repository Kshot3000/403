# Tier 1 ML pipeline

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

`ort` 2.0.0-rc.10 is pinned. The first `cargo test -p inference` downloads the CPU ONNX Runtime
binary (network required once). Later builds reuse the cache.

This Linux VM needed:
- current stable Rust (`edition2024` crate metadata on crates.io no longer parses with Cargo 1.83)
- `libssl-dev`, `g++`, and `libstdc++-dev`
- if `rust-lld` cannot find `-lstdc++`:
  `export LIBRARY_PATH="/usr/lib/gcc/x86_64-linux-gnu/13:/usr/lib/x86_64-linux-gnu"`

## Offline build

1. Vendor Python wheels and install with `pip install --no-index --find-links <wheelhouse> -r requirements.txt`.
2. Train on a machine that already has the wheels; copy `tier1_classifier.onnx` next to the service.
3. Pre-seed the `ort` download cache (`~/.cache/ort.pyke.io`) or vendor a CPU ONNX Runtime
   library. If the runtime cannot be fetched, `cargo test -p inference` still passes through the
   heuristic fallback as long as the crate itself compiled.
4. If the ONNX model or runtime is missing, `Tier1Scorer::load_default()` uses the deterministic
   heuristic fallback and `cargo test -p inference` still passes. The 1,000-vector ONNX latency
   test runs only when `tier1_classifier.onnx` is present.

## Mordor / OTRF JSONL

```bash
python3 train_tier1_onnx.py --dataset /path/to/mordor-jsonl --samples 8000
```

Labeled rows (`label` / `is_malicious`) are extracted with the same 20-feature contract and mixed
with synthetic windows. Unlabeled JSONL is ignored.
