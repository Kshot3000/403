# Local AI PC Security System (Consumer Endpoint Detection & Response)

## Overview
This starter kit provides the complete architectural blueprint, interface contracts, schemas, GBNF grammars, and starter code to build a **local-first, privacy-preserving AI Endpoint Security (EDR) application for Windows consumer PCs**.

Instead of relying on cloud lookups or static antivirus signatures, the system uses a **two-tier local AI architecture**:
1. **Tier 1 (Always-On Behavioral Classifier):** A sub-millisecond ONNX model (LightGBM / Isolation Forest) embedded directly in a Rust Windows Service. Scores process trees, file-write velocity, and network activity in `<1 ms` using `<2% CPU` and `<150 MB RAM`.
2. **Tier 2 (On-Demand Local Reasoning SLM):** A quantized 3B–4B parameter model (`Q4_K_M`, ~2–2.5 GB) via `llama.cpp` (Vulkan/DirectML with AVX2 CPU fallback). Loads **only** when Tier 1 flags an anomaly, evaluates the full process lineage using grammar-constrained JSON output, and auto-unloads after 2–3 minutes of idle time.

---

## Hardware Profiles
* **Development & Training Workstation (Recommended):** Windows 11, NVIDIA RTX 3090 (24 GB VRAM) or equivalent, 64–128 GB RAM, Hyper-V/VMware for isolated malware/Atomic Red Team simulation VMs.
* **Target Consumer PC (Deployment):** Standard Windows 10/11 PC, 8–16 GB RAM, integrated GPU (Intel Iris Xe / AMD Radeon) or entry-level dGPU, zero cloud dependency.

---

## Repository & Kit Structure
```text
local-ai-pc-security-starter/
├── README.md                            # This file
├── ARCHITECTURE.md                      # System design, IPC, security boundaries & prompt-injection defense
├── AI_TEAM_HANDOFF.md                   # Multi-agent task split, ownership & merge rules
├── ROADMAP_AND_MILESTONES.md            # Phased build plan (Phases 1–6) with acceptance criteria
├── schemas/
│   ├── telemetry_event.schema.json      # Normalized ETW telemetry & process-tree JSON Schema
│   ├── tier1_feature_vector.schema.json # 20-feature numeric vector spec for ONNX scoring
│   ├── tier2_triage_verdict.schema.json # Strict output schema for Tier 2 SLM
│   └── tier2_verdict.gbnf               # llama.cpp GBNF grammar enforcing schema & action enums
├── prompts/
│   └── tier2_triage_system_prompt.md    # Hardened prompt template with XML untrusted-data delimiters
├── starter_scaffold/
│   ├── Cargo.toml                       # Rust workspace manifest
│   ├── crates/
│   │   ├── common/src/lib.rs            # Shared Rust data contracts
│   │   └── service/src/etw_collector.rs # Starter ETW collector using ferrisetw
│   └── ml_pipeline/
│       ├── requirements.txt             # Python dependencies for Tier 1 training/ONNX export
│       └── train_tier1_onnx.py          # Starter LightGBM -> ONNX training & benchmark script
└── testing/
    └── atomic_red_team_test_plan.md     # Isolated Windows VM lab & validation test matrix
```

---

## Quick Start for the Engineering / AI Team
1. **Read `AI_TEAM_HANDOFF.md` first** to assign agents to the 5 parallel workstreams (Telemetry/Core, ML/ONNX, SLM Triage, Containment, Tauri UI).
2. **Lock the contracts in `schemas/` and `crates/common/src/lib.rs`** before writing parallel code—all components communicate via these exact types.
3. **Bootstrap the Rust workspace:**
   ```powershell
   cd starter_scaffold
   cargo check
   ```
4. **Bootstrap the Tier 1 ML pipeline** (in a Python 3.11+ venv):
   ```powershell
   cd starter_scaffold/ml_pipeline
   pip install -r requirements.txt
   python train_tier1_onnx.py
   ```
5. **Set up the isolated test VM** following `testing/atomic_red_team_test_plan.md` before running any simulated attack chains.

---

## License

403 is free software under the [MIT License](LICENSE). Anyone may use, change,
share or sell it, as long as they keep the license notice.

Libraries and AI models that 403 uses keep their own licenses.
