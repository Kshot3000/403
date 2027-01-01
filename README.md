# 403: AI PC security for Windows

[![License: MIT](https://img.shields.io/github/license/Kshot3000/403)](LICENSE)

403 is a free, open-source security app for home PCs in which an AI does security work. When a program looks like an attack, 403 freezes it. An AI that you choose investigates it, and 403 acts on the verdict.

403 is in development. There is no installable release yet.

[Try it](https://403.kshot.tech/): the page has a simulation demo.

1. **Hold.** 403's rules and detection model notice a suspicious program. A Windows service freezes it before it can go on, for at most three minutes.
2. **Investigate.** The AI reads the evidence that 403 recorded: the command, what started the program, how its file is built, what it connected to and changed, and whether this PC ran it before.
3. **Decide.** Harmless programs are released. Harmful ones stay frozen until you end them or let them run. When the AI isn't sure, you decide. Each verdict shows the facts it rests on.
4. **Learn.** After an attack, the AI can suggest a rule. 403 tests it on the program starts it recorded on your PC, and keeps it only if it would have stopped none of them. From then on it stops that attack at once, without the AI.

You choose the AI:

| AI | Where it runs | You need |
| --- | --- | --- |
| Claude, ChatGPT or Muse | Online | Your own API key |
| Gemma 4 E4B | Inside 403 | A 5 GB download |
| Ollama or LM Studio | On your PC | A model that you installed there |

403 tests a model on two practice cases before it relies on it.

**What the AI can't do.** It can't run commands or choose actions. It reads numbered facts and gives a verdict, and the service applies fixed rules to it. It can't release a program that the ransomware rule froze. If it fails or is too slow, 403 releases the program and warns you, as it does without an AI. See [how this is enforced](ARCHITECTURE.md#6-ai-guard).

**What leaves your PC.** Nothing, unless you choose an online AI. Then 403 sends the evidence about one suspicious program at a time, and first takes out your account name, your PC's name and the passwords it recognizes. API keys are kept in Windows Credential Manager.

The AI guard is off until you choose an AI. These parts always run on the PC:

- **Rules** watch what programs do. They freeze a program that scrambles many files quickly, and warn about password theft, deleted backups and other attack commands.
- **A detection model** checks the file of each unsigned program when it starts, and warns when it looks like known malware. On newer programs than it was trained on, it caught 87.5% of the harmful ones and flagged 0.3% of the safe ones. See [the full results and limits](starter_scaffold/ml_pipeline/file_model/README.md).
- **Written explanations** say what each alert means and what to do.
- **An optional chat** with Gemma answers questions about an alert. See [how the model was chosen](evals/alert_chat/README.md).

A model that scores behavior (`tier1_onnx.rs`) and one that reviews alerts (`tier2_slm.rs`) are in the code, but no model for either ships yet.

---

## Hardware Profiles
* **Development & Training Workstation (Recommended):** Windows 11, NVIDIA RTX 3090 (24 GB VRAM) or equivalent, 64–128 GB RAM, Hyper-V/VMware for isolated malware/Atomic Red Team simulation VMs.
* **Target Consumer PC (Deployment):** Standard Windows 10/11 PC, 8–16 GB RAM, integrated GPU (Intel Iris Xe / AMD Radeon) or entry-level dGPU. An online AI is optional.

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
