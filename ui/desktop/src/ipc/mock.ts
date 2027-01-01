import { RollbackRejectedError } from "./errors";
import type {
  ChatAction,
  ChatStatus,
  ContainmentLedgerRecord,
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
        rule_id: "ransomware_fast_path",
        severity: "critical",
        pid: 4242,
        image_name: "locker.exe",
        lineage: ["explorer.exe", "archive.exe", "locker.exe"],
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
        lineage: ["explorer.exe", "document.exe", "powershell.exe"],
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
        rule_id: "unsigned_user_writable_path",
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

function seedLedger(): ContainmentLedgerRecord[] {
  return [
    {
      action_id: "act-suspend-4242",
      alert_id: 1,
      event_id: "550e8400-e29b-41d4-a716-446655440001",
      action_kind: "suspend_process_tree",
      target_pid: 4242,
      target_ip: null,
      target_path: String.raw`C:\Users\Public\locker.exe`,
      vault_id: null,
      firewall_rule: null,
      timestamp_utc: "2026-12-19T07:00:00Z",
      status: "active",
      rollback_at_utc: null,
      rollback_error: null,
      rollback_handle: '{"kind":"suspended","pids":[4242],"root_pid":4242}',
    },
    {
      action_id: "act-fw-4242",
      alert_id: 1,
      event_id: "550e8400-e29b-41d4-a716-446655440001",
      action_kind: "block_outbound_ip",
      target_pid: 4242,
      target_ip: "203.0.113.10",
      target_path: String.raw`C:\Users\Public\locker.exe`,
      vault_id: null,
      firewall_rule: "403-Block-4242",
      timestamp_utc: "2026-12-19T07:00:01Z",
      status: "active",
      rollback_at_utc: null,
      rollback_error: null,
      rollback_handle: '{"kind":"firewall","rule_name":"403-Block-4242"}',
    },
    {
      action_id: "act-fw-5100",
      alert_id: 2,
      event_id: "550e8400-e29b-41d4-a716-446655440002",
      action_kind: "block_outbound_ip",
      target_pid: 5100,
      target_ip: "198.51.100.24",
      target_path: String.raw`C:\Users\Public\powershell.exe`,
      vault_id: null,
      firewall_rule: "403-Block-5100",
      timestamp_utc: "2026-12-19T07:05:00Z",
      status: "active",
      rollback_at_utc: null,
      rollback_error: null,
      rollback_handle: '{"kind":"firewall","rule_name":"403-Block-5100"}',
    },
    {
      action_id: "act-q-11",
      alert_id: 3,
      event_id: "550e8400-e29b-41d4-a716-446655440003",
      action_kind: "quarantine_file",
      target_pid: 6200,
      target_ip: null,
      target_path: String.raw`C:\Users\Public\dropper.exe`,
      vault_id: "11",
      firewall_rule: null,
      timestamp_utc: "2026-12-19T07:08:01Z",
      status: "active",
      rollback_at_utc: null,
      rollback_error: null,
      rollback_handle: '{"kind":"quarantine","vault_id":"11"}',
    },
  ];
}

function trayFrom(
  incidents: IncidentRecord[],
  actions: ContainmentLedgerRecord[],
  connected: boolean,
) {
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
  ) || actions.some((entry) => entry.status === "active");
  if (action) {
    return {
      tray_state: "action_required" as const,
      protection_label: "Action Required",
    };
  }
  if (incidents.some((incident) =>
    (incident.risk_score ?? 0) >= 0.65 ||
    ["critical", "high", "medium"].includes(incident.alert.severity.toLowerCase()),
  )) {
    return {
      tray_state: "triage_active" as const,
      protection_label: "At Risk",
    };
  }
  return { tray_state: "awaiting_score" as const, protection_label: "Waiting for first score" };
}

export class MockBridge {
  connected = true;
  assessmentsHidden = false;
  windowMode: DesktopSnapshot["window_mode"] = "visible";
  incidents = seedIncidents();
  quarantine = seedQuarantine();
  containmentActions = seedLedger();

  snapshot(): DesktopSnapshot {
    if (!this.connected) {
      return {
        product: "403",
        ui_binary: "403.exe",
        service_name: "403Service",
        pipe_name: String.raw`\\.\pipe\403Ipc`,
        vault_dir: VAULT,
        connected: false,
        assessments_hidden: this.assessmentsHidden,
        learning_mode: false,
        learning_remaining_secs: 0,
        alert_count: 0,
        tray_state: "disconnected",
        protection_label: "Not connected",
        window_mode: this.windowMode,
        ram_budget_mb: this.windowMode === "hidden_to_tray" ? 15 : 80,
        incidents: [],
        quarantine: [],
        containment_actions: [],
        model: {
          offline: true,
          cloud_calls: false,
          tier1_model: "tier1_classifier.onnx",
          tier1_loaded: false,
          tier2_model: "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
          tier2_loaded: false,
          models_dir: String.raw`C:\ProgramData\403\models`,
        },
      };
    }
    const tray = trayFrom(this.incidents, this.containmentActions, this.connected);
    return {
      product: "403",
      ui_binary: "403.exe",
      service_name: "403Service",
      pipe_name: String.raw`\\.\pipe\403Ipc`,
      vault_dir: VAULT,
      connected: this.connected,
      assessments_hidden: this.assessmentsHidden,
      learning_mode: true,
      learning_remaining_secs: 86400,
      alert_count: this.incidents.length,
      review_health: { state: "off", queued: 0, admission_drops: 0 },
      tray_state: tray.tray_state,
      protection_label: tray.protection_label,
      window_mode: this.windowMode,
      ram_budget_mb: this.windowMode === "hidden_to_tray" ? 15 : 80,
      incidents: this.incidents.map((incident) => this.assessmentsHidden
        ? { ...incident, tier2_summary: null, tier2_verdict: null }
        : { ...incident }),
      quarantine: this.quarantine.map((entry) => ({ ...entry })),
      containment_actions: this.containmentActions.map((action) => ({ ...action })),
      scoring_health: { backend: "heuristic", heuristic_reason: "heuristic_only", evaluations: 0, scoring_failures: 0, last_score_failed: null },
      model: {
        offline: true,
        cloud_calls: false,
        tier1_model: "tier1_classifier.onnx",
        tier1_loaded: false,
        tier2_model: "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
        tier2_loaded: false,
        models_dir: String.raw`C:\ProgramData\403\models`,
      },
    };
  }

  chatStatus: ChatStatus = {
    phase: "missing",
    done_bytes: 0,
    total_bytes: 4_977_171_584,
    problem: null,
    answer: { id: 0, text: "", running: false },
  };

  /** Stands in for the download and the model, one step per action. */
  chat(action: ChatAction): ChatStatus {
    const status = structuredClone(this.chatStatus);
    if (action === "download") Object.assign(status, { phase: "ready", done_bytes: status.total_bytes });
    if (action === "remove") Object.assign(status, { phase: "missing", done_bytes: 0 });
    if (action === "ask") {
      status.answer = { id: status.answer.id + 1, text: "This is a sample answer from the preview.", running: false };
    }
    return (this.chatStatus = status);
  }

  listContainmentActions(limit = 50): ContainmentLedgerRecord[] {
    return this.containmentActions.slice(0, Math.max(limit, 1)).map((action) => ({
      ...action,
    }));
  }

  rollbackContainment(actionId: string): RollbackResult {
    return this.rollback(actionId, null);
  }

  resumeProcess(actionId: string): RollbackResult {
    return this.rollback(actionId, "suspend_process_tree");
  }

  removeFirewallRule(actionId: string): RollbackResult {
    return this.rollback(actionId, "block_outbound_ip");
  }

  restoreQuarantine(actionId: string): RollbackResult {
    return this.rollback(actionId, "quarantine_file");
  }

  private rollback(
    actionId: string,
    expected: ContainmentLedgerRecord["action_kind"] | null,
  ): RollbackResult {
    const action = this.containmentActions.find((row) => row.action_id === actionId);
    if (!action) {
      throw new RollbackRejectedError({
        action_id: actionId,
        code: "unknown_action",
        message: `unknown containment action id ${actionId}`,
      });
    }
    if (action.status === "rolled_back") {
      throw new RollbackRejectedError({
        action_id: actionId,
        code: "already_rolled_back",
        message: `action ${actionId} was already rolled back`,
      });
    }
    if (expected && action.action_kind !== expected) {
      throw new RollbackRejectedError({
        action_id: actionId,
        code: "kind_mismatch",
        message: `action ${actionId} is ${action.action_kind}, expected ${expected}`,
      });
    }
    if (action.target_pid === 0 || action.target_pid === 4) {
      throw new RollbackRejectedError({
        action_id: actionId,
        code: "rollback_failed",
        message: `refusing to resume protected PID ${action.target_pid}`,
      });
    }

    if (action.action_kind === "suspend_process_tree") {
      for (const incident of this.incidents) {
        if (incident.alert.pid === action.target_pid) {
          incident.suspended = false;
        }
      }
    }
    if (action.action_kind === "block_outbound_ip" && action.firewall_rule) {
      for (const incident of this.incidents) {
        if (incident.firewall_rule === action.firewall_rule) {
          incident.firewall_rule = null;
        }
      }
    }
    if (action.action_kind === "quarantine_file" && action.vault_id) {
      const vaultId = Number(action.vault_id);
      const entry = this.quarantine.find((row) => row.id === vaultId);
      if (entry) {
        entry.restored = true;
      }
      for (const incident of this.incidents) {
        if (incident.quarantine_id === vaultId) {
          incident.quarantine_id = null;
        }
      }
    }

    action.status = "rolled_back";
    action.rollback_at_utc = "2026-12-19T07:10:00Z";
    action.rollback_error = null;
    return {
      detail: `rolled back ${action.action_id}`,
      action: { ...action },
      snapshot: this.snapshot(),
    };
  }
}

export const sharedMock = new MockBridge();
