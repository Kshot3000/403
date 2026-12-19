# Tier 1 model-load receipt (development)

The native development probe from the Tier 1 stack writes one JSON record to stdout. From `starter_scaffold`, use an approved local ONNX artifact, not an arbitrary downloaded model:

```powershell
cargo run --locked -p inference --example tier1_status -- --model C:\403-test\tier1_classifier.onnx | Set-Content -Encoding utf8 tier1-status.json
```

For a no-model smoke, replace the `--model` option and path with `--heuristic-only`. Open **Local model → Tier 1 model-load receipt** in the preview and choose the UTF-8 JSON file. The preview reads at most 2 KB and neither stores nor uploads the file. It will display only the probe's recorded model selection.

The probe creates its own scorer; it does not reach the Windows service, check protection, or exercise a live alert. The receipt is local and unsigned. Only future Windows IPC connected to the service can report live scoring status.
