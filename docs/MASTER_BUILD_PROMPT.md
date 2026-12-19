# Project 403 — Local AI Endpoint Security (Windows EDR) — Master Build Spec

Set by Kyle Cox, 2026-12-18. This spec is the authority for the hourly builder loop.
Where the uploaded starter kit conflicts with this spec, **this spec wins** (notably the
IPC pipe name: `\\.\pipe\403Ipc`, not the starter kit's `LocalAISecurityIpc`).

403 is a 100% offline, local-first AI Endpoint Detection & Response (EDR) application
for consumer Windows 10/11 PCs.

## 0. Product Positioning (Kyle, 2026-12-18)
**403 is to consumer security what Norton 360 / McAfee are — a complete, all-in-one,
set-and-forget protection suite for ordinary PC users — except every detection and
triage decision is made by AI models running locally on the PC instead of cloud
signatures and cloud reputation lookups.** The suite experience consumers already
understand is the bar; local AI is the engine and the differentiator.

Suite-parity expectations (the experience, not the branding — never copy Norton/McAfee
names, trade dress, or assets):
- One dashboard, one tray icon, one plain-language protection status at all times
  (Protected / At Risk / Action Required).
- Real-time protection always on, plus on-demand and scheduled scans
  (quick / full / custom) driven by the local models and behavioral engine.
- Quarantine with one-click restore, firewall controls, and an alert history whose
  explanations a non-technical user can understand (Tier 2 plain-English summaries
  are the headline feature here).
- Set-and-forget operation inside the resource budgets in §2 — a consumer suite that
  slows the PC down has failed, however good its detection is.
- Model/component updates are explicit, user-approved downloads; protection itself
  never depends on them and works fully offline. No cloud reputation lookups, no
  telemetry leaving the PC, no account required to be protected.
- Non-goals for v1 unless Kyle directs otherwise: VPN, password manager, cloud
  backup, and identity-theft bundles (the paid add-on sprawl of the incumbent
  suites is part of what 403 is *not*).

## 0.1 US-Based Open-Source Preference (Kyle, 2026-12-18)
**Prefer United States–based open-source models and tools wherever a comparable
option exists.** This is a preference, not an absolute ban: a non-US component may
be used only when there is no comparable US-based alternative, or it measurably
outperforms the US option — and the reason must be documented in the repo where the
choice is made.

Applied to the current stack:
- **Tier 2 models — US first:** Llama-3.2-3B-Instruct (Meta, USA) and Phi-4-mini
  (Microsoft, USA) are now the **primary** Tier 2 models. Qwen3-4B /
  Qwen2.5-3B-Instruct (Alibaba, China) are demoted to documented-exception status:
  use them only if they measurably beat the US models on the triage eval suite,
  with the numbers recorded.
- **Already US-based, keep:** ONNX Runtime and LightGBM (Microsoft), PyRIT
  (Microsoft), Sysmon (Microsoft), Garak (NVIDIA), Atomic Red Team (Red Canary),
  OSQuery (Meta), Promptfoo, Guardrails AI.
- **Non-US exceptions already in the stack (no comparable US equivalent — kept and
  flagged, not hidden):** llama.cpp (community project originated in Bulgaria),
  scikit-learn (originated in France), ferrisetw. If a comparable US-based
  alternative emerges, evaluate it first.

## 1. Project Identity & System Identifiers
- **Product Name:** 403 (Local AI Endpoint Defense)
- **Repository:** `Kshot3000/403`
- **Windows Service:** `403Service` (`403d.exe`, running as `SYSTEM`)
- **Desktop UI & System Tray:** `403.exe` (Tauri v2: Rust + React/TypeScript)
- **IPC Named Pipe:** `\\.\pipe\403Ipc` (strict Windows SDDL ACLs: `SYSTEM` + interactive user approval scope)
- **Quarantine Vault:** `C:\ProgramData\403\Vault\` (`SYSTEM`-only DACLs, AES-256-GCM encrypted payloads)
- **Firewall Rule Prefix:** `403-Block-<PID>`

## 2. Target Hardware & Strict Resource Budgets
- **Dev/Training Environment:** Windows 11 workstation (RTX 3090, 128 GB RAM) + isolated Windows 11 VM (8 GB RAM, 4 vCPUs) for attack simulation.
- **Target Consumer Deployment:** Standard Windows 10/11 PC (8–16 GB RAM, integrated GPU or entry-level dGPU, zero cloud dependency).
- **Resource Ceilings:**
  - Always-on service (`403d.exe` + Tier 1 ONNX): `< 150 MB` RAM, `< 2%` average CPU.
  - Tier 2 SLM spike: `< 3.0 GB` RAM/VRAM, **lazy-loaded only on Tier 1 alerts**, auto-unloaded after `180 seconds` idle.
  - Tauri UI (`403.exe`): `< 80 MB` RAM active, `< 15 MB` minimized to tray.

## 3. Architecture: Two-Tier Local AI Pipeline
1. **User-Mode Telemetry Daemon (No Kernel Driver in v1):**
   - Consume Windows ETW providers: `Microsoft-Windows-Kernel-Process`, `Microsoft-Windows-Kernel-File`, `Microsoft-Windows-TCPIP`, `Microsoft-Windows-DNS-Client`, and `Microsoft-Windows-PowerShell` (Script Block Logging).
   - Maintain a 60-second in-memory process-tree graph (`pid -> ppid -> lineage`), Authenticode signature cache (`WinVerifyTrust`), and a 7-day SQLite (WAL mode) behavioral baseline.
2. **Deterministic Guardrails + Tier 1 Always-On Classifier (`< 1 ms`):**
   - Hard heuristics for immediate high-signal threats (e.g., >50 high-entropy file writes in <3s, Office/browser spawning encoded PowerShell, unsigned binary executing from `%TEMP%`/`%APPDATA%`).
   - Extract a fixed 20-float feature vector and score in-process via ONNX Runtime (`risk_score` 0.0–1.0).
3. **Tier 2 On-Demand Local Reasoning SLM:**
   - Triggered only when `risk_score >= 0.65` or a high-signal heuristic fires.
   - Outputs grammar-constrained JSON (`verdict`, `confidence`, `mitre_tactic`, `recommended_action`, `plain_english_summary`, `key_indicators`).
4. **Safe, Reversible Containment Engine:**
   - Hardcoded allowlist protecting critical OS processes (`System`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`).
   - Always **suspend before kill** (`NtSuspendProcess` / `NtResumeProcess`), isolate outbound traffic per app/IP (`INetFwPolicy2`), and encrypt/quarantine dropped files with 1-click rollback.

## 4. Required Open-Source AI & Engineering Stack (ONLY these)
### Tier 1: Always-On Behavioral ML
- **LightGBM** & **scikit-learn** (Isolation Forest) — train the 20-feature tabular classifier and anomaly detector.
- **onnxmltools** & **skl2onnx** — export trained models to a single `< 15 MB` `tier1_classifier.onnx`.
- **ONNX Runtime (`ort` crate for Rust)** — embed in-process inside `403d.exe` for `< 1 ms` CPU/DirectML/NPU scoring.

### Tier 2: Local SLM Inference & Models
- **llama.cpp** (Primary) — quantized GGUF models with Vulkan/DirectML auto-detection, AVX2 CPU fallback, native `--grammar-file` GBNF enforcement. *(Optional prototyping/Rust-native alternatives: **Kinetic** or **LocalAI**.)*
- **Open-Weight Models (3B–4B `Q4_K_M`, ~2–2.5 GB):** **Llama-3.2-3B-Instruct** (Meta, USA) and **Phi-4-mini** (Microsoft, USA) primary per the §0.1 US-based preference; **Qwen3-4B** / **Qwen2.5-3B-Instruct** only as a documented, measured exception (see §0.1).

### AI Red-Teaming & Prompt-Injection Hardening
- **Promptfoo** — local CLI and CI test runner for automated prompt-injection and structured-output regression testing.
- **Garak** — automated LLM vulnerability scanner for jailbreaks and injection bypasses.
- **PyRIT** — scripted adversarial red-teaming against the Tier 2 triage prompt.
- **Guardrails AI** — offline structured I/O validation during evaluation.

### Telemetry, Training Data & Validation Lab
- **ferrisetw** — Rust user-mode Windows ETW consumer.
- **OTRF Security Datasets (Mordor)** — baseline Windows attack telemetry for Tier 1 training.
- **Atomic Red Team** — MITRE ATT&CK simulations inside the isolated Windows 11 VM.
- **Sysmon** & **OSQuery** — VM reference tools to verify `403d.exe` captures all process/file/network events without drops.

## 5. Mandatory Security Constraints
- **Zero Cloud Calls:** Every classification, signature check, and triage step must run 100% offline.
- **Prompt-Injection Defense:** Wrap all untrusted telemetry fields (filenames, command lines, domains) inside `<untrusted_telemetry_data>...</untrusted_telemetry_data>` tags, strip `<` and `>` before interpolation, enforce a strict **GBNF grammar** on `llama.cpp`, and NEVER let the SLM output shell commands — only fixed Rust action enums (`log_only`, `prompt_user`, `suspend_process_tree`, `block_outbound_ip`, `quarantine_file`).
- **Ransomware Fast-Path:** If the rapid high-entropy file-write heuristic fires, invoke `NtSuspendProcess` immediately before waiting on Tier 2 inference.

## 6. Parallel Execution Plan (5 Workstreams)
Organize the repository as a Rust workspace + Python ML pipeline + Tauri UI, and implement in this order:
1. **Core Telemetry & Storage (`crates/common`, `crates/service`):** Shared schemas/types, `ferrisetw` collector, 60s process-tree graph, SQLite WAL baseline, and `\\.\pipe\403Ipc` server.
2. **Tier 1 ML & ONNX (`ml_pipeline/`, `crates/inference`):** Zero-skew 20-feature extractor (Python + Rust), LightGBM training script using Mordor + clean VM logs, ONNX export, and `ort` integration (`p99 < 1 ms`, `FPR < 0.5%`).
3. **Tier 2 SLM & Red-Teaming (`crates/inference`, `schemas/tier2_verdict.gbnf`, `evals/`):** `llama.cpp` sidecar manager with 180s idle unload, XML sanitizer, GBNF grammar, and Promptfoo/Garak/PyRIT prompt-injection test suite.
4. **Win32 Containment (`crates/containment`):** `NtSuspendProcess`/`NtResumeProcess` tree traversal, OS-critical allowlist, `INetFwPolicy2` firewall blocking, and AES-256-GCM Quarantine Vault with rollback.
5. **UI & Packaging (`ui/`, `installer/`):** Tauri v2 tray app (Live Shield Dashboard, Process Tree Alert Viewer, Quarantine Vault, Hardware-Aware GGUF Model Downloader) and WiX MSI installer.

## First Step
Confirm the workspace directory layout, lock the shared Rust structs in `crates/common/src/lib.rs` and the 20-feature index map, and begin implementing Workstreams 1 and 2 in parallel.
