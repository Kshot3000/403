import type {
  DesktopSnapshot,
  IncidentRecord,
  QuarantineRecord,
  RollbackResult,
} from "./types";

const VAULT = String.raw`C:\ProgramData\403\Vault`;

function seedIncidents(): IncidentRecord[] {
  return [
    {
      alert: {
        id: 1,
        event_id: "550e8400-e29b-41d4-a716-446655440001",
        timestamp_utc: "2026-12-19T07:00:00Z",
        rule_id: "ransomware_burst",
        severity: "critical",
        pid: 4242,
        image_name: "locker.exe",
        summary: "Unsigned binary wrote high-entropy files in a short burst.",
        action_taken: "suspend_process_tree",
        learning_mode: false,
        fast_path_override: true,
      },
      risk_score: 0.94,
      tier2_verdict: "malicious",
      tier2_summary: "A process wrote many high-entropy files in a few seconds.",
      suspended: true,
      firewall_rule: "403-Block-4242",
      quarantine_id: null,
    },
    {
      alert: {
        id: 2,
        event_id: "550e8400-e29b-41d4-a716-446655440002",
        timestamp_utc: "2026-12-19T07:05:00Z",
        rule_id: "encoded_powershell_entropy",
        severity: "high",
        pid: 5100,
        image_name: "powershell.exe",
        summary: "Encoded PowerShell launched from a user-writable folder.",
        action_taken: "block_outbound_ip",
        learning_mode: false,
        fast_path_override: false,
      },
      risk_score: 0.81,
      tier2_verdict: "suspicious",
      tier2_summary:
        "Encoded PowerShell started and then reached an unfamiliar address.",
      suspended: false,
      firewall_rule: "403-Block-5100",
      quarantine_id: null,
    },
    {
      alert: {
        id: 3,
        event_id: "550e8400-e29b-41d4-a716-446655440003",
        timestamp_utc: "2026-12-19T07:08:00Z",
        rule_id: "unsigned_temp_binary",
        severity: "high",
        pid: 6200,
        image_name: "dropper.exe",
        summary: "Unsigned dropper quarantined from a public folder.",
        action_taken: "quarantine_file",
        learning_mode: false,
        fast_path_override: false,
      },
      risk_score: 0.88,
      tier2_verdict: "malicious",
      tier2_summary:
        "An unsigned file from a public folder was isolated in the vault.",
      suspended: false,
      firewall_rule: null,
      quarantine_id: 11,
    },
  ];
}

function seedQuarantine(): QuarantineRecord[] {
  return [
    {
      id: 11,
      original_path: String.raw`C:\Users\Public\dropper.exe`,
      vault_path: String.raw`C:\ProgramData\403\Vault\11.bin`,
      sha256:
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      quarantined_at_utc: "2026-12-19T07:08:01Z",
      restored: false,
    },
  ];
}

function trayFrom(incidents: IncidentRecord[], connected: boolean) {
  if (!connected) {
    return {
      tray_state: "disconnected" as const,
      protection_label: "Not connected",
    };
  }
  const action = incidents.some(
    (incident) =>
      incident.suspended ||
      incident.firewall_rule !== null ||
      incident.quarantine_id !== null,
  );
  if (action) {
    return {
      tray_state: "action_required" as const,
      protection_label: "Action Required",
    };
  }
  if (incidents.some((incident) => incident.risk_score >= 0.65)) {
    return {
      tray_state: "triage_active" as const,
      protection_label: "At Risk",
    };
  }
  return { tray_state: "protected" as const, protection_label: "Protected" };
}

export class MockBridge {
  connected = true;
  windowMode: DesktopSnapshot["window_mode"] = "visible";
  incidents = seedIncidents();
  quarantine = seedQuarantine();

  snapshot(): DesktopSnapshot {
    const tray = trayFrom(this.incidents, this.connected);
    return {
      product: "403",
      ui_binary: "403.exe",
      service_name: "403Service",
      pipe_name: String.raw`\\.\pipe\403Ipc`,
      vault_dir: VAULT,
      connected: this.connected,
      learning_mode: true,
      learning_remaining_secs: 86400,
      alert_count: this.incidents.length,
      tray_state: tray.tray_state,
      protection_label: tray.protection_label,
      window_mode: this.windowMode,
      ram_budget_mb: this.windowMode === "hidden_to_tray" ? 15 : 80,
      incidents: this.incidents.map((incident) => ({ ...incident })),
      quarantine: this.quarantine.map((entry) => ({ ...entry })),
      model: {
        offline: true,
        cloud_calls: false,
        tier1_model: "tier1_classifier.onnx",
        tier1_loaded: true,
        tier2_model: "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
        tier2_loaded: false,
        models_dir: String.raw`C:\ProgramData\403\models`,
      },
    };
  }

  resumeProcess(pid: number): RollbackResult {
    if (pid === 0 || pid === 4) {
      throw new Error(`refusing to resume protected PID ${pid}`);
    }
    const incident = this.incidents.find((row) => row.alert.pid === pid);
    if (!incident || !incident.suspended) {
      throw new Error(`PID ${pid} is not suspended`);
    }
    incident.suspended = false;
    return { detail: `resumed PID ${pid}`, snapshot: this.snapshot() };
  }

  removeFirewallRule(pid: number): RollbackResult {
    const name = `403-Block-${pid}`;
    const incident = this.incidents.find((row) => row.firewall_rule === name);
    if (!incident) {
      throw new Error(`firewall rule ${name} is not present`);
    }
    incident.firewall_rule = null;
    return { detail: `removed ${name}`, snapshot: this.snapshot() };
  }

  restoreQuarantine(id: number): RollbackResult {
    const entry = this.quarantine.find((row) => row.id === id);
    if (!entry) {
      throw new Error(`quarantine id ${id} was not found`);
    }
    if (entry.restored) {
      throw new Error(`quarantine id ${id} is already restored`);
    }
    entry.restored = true;
    for (const incident of this.incidents) {
      if (incident.quarantine_id === id) {
        incident.quarantine_id = null;
      }
    }
    return {
      detail: `restored ${entry.original_path} from ${VAULT}`,
      snapshot: this.snapshot(),
    };
  }
}

export const sharedMock = new MockBridge();
