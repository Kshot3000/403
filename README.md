# Local AI PC Security System (Consumer Endpoint Detection & Response)

## Overview
This starter kit provides the complete architectural blueprint, interface contracts, schemas, GBNF grammars, and starter code to build a **local-first, privacy-preserving AI Endpoint Security (EDR) application for Windows consumer PCs**.

Everything runs on the PC, and nothing is sent to a cloud service:
1. **Rules** watch what programs do. They freeze a program that scrambles many files quickly, and warn about password theft, deleted backups and other attack commands.
2. **A detection model** checks the file of each unsigned program when it starts, and warns when it looks like known malware. On newer programs than it was trained on, it caught 87.5% of the harmful ones and flagged 0.3% of the safe ones. See [the full results and limits](starter_scaffold/ml_pipeline/file_model/README.md).
3. **Written explanations** say what each alert means and what to do.
4. **An optional chat model** (Gemma 4 E4B, a 5 GB download that you start yourself) answers questions about an alert on the PC. It only explains, and never decides what 403 blocks. See [how it was chosen](evals/alert_chat/README.md).

A model that scores behavior (`tier1_onnx.rs`) and one that reviews alerts (`tier2_slm.rs`) are in the code, but no model for either ships yet.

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

Libraries and AI models that 403 uses keep their own licenses. The installer
includes [the full list](installer/THIRD_PARTY_NOTICES.txt).
