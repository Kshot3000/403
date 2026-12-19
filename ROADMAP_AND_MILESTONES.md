# Phased Build Roadmap & Milestones

## Phase 1: User-Mode Telemetry Collector (Days 1–4)
* [ ] Initialize Rust workspace (`common`, `service`, `inference`, `containment`).
* [ ] Subscribe to ETW providers: `Kernel-Process`, `Kernel-File`, `TCPIP`, `DNS-Client`, `PowerShell`.
* [ ] Build 60-second in-memory process-tree graph (`HashMap<u32, ProcessNode>`).
* [ ] Implement Authenticode digital signature checker (`WinVerifyTrust`) with an LRU cache keyed by file path + mtime.
* [ ] **Milestone 1 Gate:** Run service for 1 hour on a normal Windows desktop; verify `< 2%` CPU, `< 100 MB` RAM, zero dropped process-creation events.

## Phase 2: Deterministic Guardrails & Local Baseline (Days 5–7)
* [ ] Initialize SQLite (WAL mode) with tables: `baseline_binaries`, `baseline_domains`, `alerts`, `quarantine_vault`.
* [ ] Implement 7-day Learning Mode flag (logs anomalies without aggressive auto-blocking, except ransomware burst).
* [ ] Implement 5 high-signal deterministic rules:
  1. Office/Browser spawning `powershell.exe` / `cmd.exe` / `wscript.exe` / `mshta.exe`.
  2. PowerShell invoked with `-EncodedCommand` / `-enc` and high command-line entropy (`> 4.5`).
  3. Unsigned binary executing from `%TEMP%`, `%APPDATA%`, or `C:\Users\Public`.
  4. Rapid file modification burst: `> 50` files written/renamed in `< 3s` with average Shannon entropy `> 7.2`.
  5. Credential access heuristics (attempting to open handle to `lsass.exe` or `vssadmin delete shadows`).
* [ ] **Milestone 2 Gate:** All 5 rules trigger reliably in `< 50 ms` against safe simulation scripts in the Windows VM.

## Phase 3: Tier 1 ONNX Behavioral Model (Days 8–12)
* [ ] Collect 24 hours of benign baseline telemetry from clean Windows VM + dev PC.
* [ ] Run Atomic Red Team simulations in isolated VM to capture labeled malicious telemetry.
* [ ] Train LightGBM binary classifier on the 20-feature vector and export to `tier1_classifier.onnx`.
* [ ] Embed `ort` (ONNX Runtime) in `crates/inference` and wire into the real-time event pipeline.
* [ ] **Milestone 3 Gate:** p99 inference latency `< 1 ms`; false positive rate `< 0.5%` on 24h benign holdout set.

## Phase 4: Tier 2 Local SLM Triage & Prompt-Injection Hardening (Days 13–17)
* [ ] Bundle `llama.cpp` server/library with Vulkan/DirectML auto-detection and CPU AVX2 fallback.
* [ ] Test candidate 3B–4B Q4_K_M models (e.g., Qwen2.5-3B-Instruct, Qwen3-4B, Llama-3.2-3B-Instruct, Phi-4-mini) on consumer hardware benchmarks.
* [ ] Enforce `schemas/tier2_verdict.gbnf` grammar and XML telemetry sandboxing.
* [ ] Implement 180-second idle unload timer.
* [ ] **Milestone 4 Gate:** 100% valid JSON output across 100 test alerts; 0% bypass rate on 10 prompt-injection test cases; RAM returns to `< 150 MB` after 3 minutes idle.

## Phase 5: Reversible Containment Engine (Days 18–21)
* [ ] Implement `NtSuspendProcess` / `NtResumeProcess` tree traversal.
* [ ] Implement `INetFwPolicy2` per-app / per-IP firewall rules with automatic cleanup tags.
* [ ] Implement AES-256-GCM Quarantine Vault with `SYSTEM`-only DACLs.
* [ ] **Milestone 5 Gate:** Dummy ransomware simulator is frozen after `< 15` files touched; 1-click rollback restores process/files cleanly.

## Phase 6: Tauri Desktop UI, Hardening & MSI Packaging (Days 22–28)
* [ ] Build Tauri v2 frontend + Named Pipe client.
* [ ] Implement live Process Tree visualizer and Alert Action modal.
* [ ] Build First-Run Wizard (hardware scan -> recommended GGUF model download with SHA-256 verification).
* [ ] Package with WiX Toolset into signed MSI installer.
* [ ] **Milestone 6 Gate:** Clean install on a fresh 8 GB RAM consumer Windows 11 VM with no dev tools installed; passes full end-to-end Atomic Red Team test suite.
