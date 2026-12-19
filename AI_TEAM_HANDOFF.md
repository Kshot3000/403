# Multi-Agent AI Team Handoff & Orchestration Guide

This document divides the build into **5 parallel workstreams** so multiple AI coding agents can implement the system simultaneously without merge conflicts.

---

## Golden Rules for All Agents
1. **Schema-First Contract:** Never change field names or types in `schemas/*.json` or `crates/common/src/lib.rs` without updating all downstream consumers.
2. **Zero Cloud Calls:** Every inference step, signature check, and lookup must work 100% offline.
3. **Consumer Resource Budget:**
   * Always-on service (Telemetry + Tier 1): `< 150 MB RAM`, `< 2% average CPU`.
   * Tier 2 SLM active spike: `< 3.0 GB RAM/VRAM`, must auto-unload after `180 seconds` idle.
   * UI (Tauri): `< 80 MB RAM` when open, `< 15 MB` when minimized to tray.
4. **Defensive Safety:** Every containment action must support rollback (`Resume`, `Unblock`, `Restore`).

---

## Agent Workstream Assignments

### Agent 1: Core Telemetry & Storage Engineer (Rust)
* **Scope:** `crates/common`, `crates/service` (ETW collector, Process Tree Graph, SQLite baseline).
* **Deliverables:**
  1. Complete `etw_collector.rs` using `ferrisetw` to subscribe to Process, File, TCPIP/DNS, and PowerShell ETW providers.
  2. Build an in-memory 60-second sliding-window `ProcessTreeGraph` linking `pid -> parent_pid -> children` and aggregating file-write velocity + Shannon entropy.
  3. Implement SQLite (WAL mode via `rusqlite`) to store the 7-day baseline of known signed binaries and normal outbound domains.
  4. Expose a JSON-RPC / length-prefixed JSON interface over Windows Named Pipe (`\\.\pipe\LocalAISecurityIpc`).
* **Acceptance Test:** Launches as a console app (elevated) or Windows Service, captures `notepad.exe` and `powershell.exe` process trees into valid `telemetry_event.schema.json` objects at >1,000 events/sec with <2% CPU.

### Agent 2: Tier 1 ML & ONNX Engineer (Python + Rust)
* **Scope:** `ml_pipeline/` and `crates/inference/src/tier1_onnx.rs`.
* **Deliverables:**
  1. Implement the 20-feature extractor matching `schemas/tier1_feature_vector.schema.json` in both Python (training) and Rust (production)—ensuring **zero train/serve feature skew**.
  2. Expand `train_tier1_onnx.py` to ingest public threat datasets (Mordor / Security Datasets) + clean Windows traces collected in the test VM.
  3. Train LightGBM classifier, optimize for high recall / low false-positive rate (`FPR < 0.5%`), and export to `tier1_classifier.onnx` (`< 15 MB`).
  4. Integrate `ort` (ONNX Runtime for Rust) in `crates/inference` with `< 1 ms` p99 inference latency on CPU.
* **Acceptance Test:** Rust unit test loads `tier1_classifier.onnx`, scores 1,000 synthetic feature vectors in `< 500 ms` total, and flags simulated ransomware/encoded PowerShell vectors with `risk_score >= 0.85`.

### Agent 3: Tier 2 Local SLM & Prompt-Security Engineer (Rust + llama.cpp)
* **Scope:** `crates/inference/src/tier2_slm.rs`, `prompts/`, `schemas/tier2_verdict.gbnf`.
* **Deliverables:**
  1. Build a `llama.cpp` sidecar manager (or Rust FFI wrapper) supporting automatic backend selection: Vulkan/DirectML if GPU has >= 4 GB VRAM, otherwise AVX2 CPU.
  2. Implement lazy loading on first Tier 1 alert and an idle watchdog that unloads the model after 180 seconds of inactivity.
  3. Implement the XML telemetry sanitizer (escaping `<` and `>` inside untrusted strings) and load `schemas/tier2_verdict.gbnf` to guarantee strict JSON conforming to `schemas/tier2_triage_verdict.schema.json`.
  4. Add an adversarial prompt-injection test suite (10+ malicious filenames/command lines).
* **Acceptance Test:** Given a suspicious process tree with an embedded prompt-injection string in the CLI args, Tier 2 returns valid JSON matching `tier2_triage_verdict.schema.json` in `< 5 seconds` on consumer hardware and does NOT get tricked into returning `benign`.

### Agent 4: Windows Containment & Self-Protection Engineer (Rust / Win32)
* **Scope:** `crates/containment/`.
* **Deliverables:**
  1. Implement `suspend_process_tree(pid)` and `resume_process_tree(pid)` using `NtSuspendProcess` / `NtResumeProcess` via `windows-rs`.
  2. Implement hard OS-critical process allowlisting + Authenticode signature verification (`WinVerifyTrust`).
  3. Implement `block_outbound_ip` / `unblock_outbound_ip` via `INetFwPolicy2` COM API.
  4. Implement AES-256-GCM Quarantine Vault with SQLite metadata and 1-click restore.
* **Acceptance Test:** Safely freezes a dummy test executable (`dummy_ransomware.exe`), verifies zero further file writes while suspended, then cleanly resumes or quarantines and restores it.

### Agent 5: Desktop UI, Tray & Installer Engineer (Tauri + React/TypeScript + WiX)
* **Scope:** `ui/` and `installer/`.
* **Deliverables:**
  1. Scaffold a Tauri v2 Windows desktop app with system tray icon (status indicator: Green = Protected, Amber = Triage Active, Red = Action Required).
  2. Build 4 core views:
     * **Live Shield Dashboard:** CPU/RAM telemetry, Tier 1/Tier 2 status, Learning Mode countdown.
     * **Alert Feed & Process Tree Viewer:** Visual parent-child node graph + Tier 2 plain-English explanation + **Approve / Suspend / Quarantine / Rollback** buttons.
     * **Quarantine Vault:** List of isolated files with SHA-256 and Restore/Delete actions.
     * **Model Manager:** Hardware detector that recommends and downloads the appropriate Q4 GGUF model (3B vs 4B) on first run.
  3. Create WiX MSI installer script that registers the Windows Service with locked DACLs.

---

## Integration & Merge Order
1. **Sprint 1:** Agent 1 (Common types + ETW) & Agent 2 (ONNX pipeline) merge first.
2. **Sprint 2:** Agent 3 (Tier 2 SLM + GBNF) & Agent 4 (Containment) wire into the service event bus.
3. **Sprint 3:** Agent 5 (Tauri UI) connects over Named Pipe; full team executes `testing/atomic_red_team_test_plan.md`.
