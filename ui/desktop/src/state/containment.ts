import type {
  ContainmentLedgerRecord,
  QuarantineRecord,
} from "../ipc/types";

export function activeLedgerActions(
  actions: ContainmentLedgerRecord[],
): ContainmentLedgerRecord[] {
  return actions.filter((action) => action.status === "active");
}

export function ledgerTargetLabel(action: ContainmentLedgerRecord): string {
  const parts: string[] = [];
  if (action.target_pid !== null) {
    parts.push(`PID ${action.target_pid}`);
  }
  if (action.target_ip) {
    parts.push(action.target_ip);
  }
  if (action.target_path) {
    parts.push(action.target_path);
  }
  if (action.firewall_rule) {
    parts.push(action.firewall_rule);
  }
  if (action.vault_id) {
    parts.push(`vault ${action.vault_id}`);
  }
  return parts.join(" · ") || "—";
}

export function rollbackCommandFor(
  action: ContainmentLedgerRecord,
): "resume_process" | "remove_firewall_rule" | "restore_quarantine" | "rollback_containment" | null {
  if (action.status !== "active") {
    return null;
  }
  switch (action.action_kind) {
    case "suspend_process_tree":
      return "resume_process";
    case "block_outbound_ip":
      return "remove_firewall_rule";
    case "quarantine_file":
      return "restore_quarantine";
    default:
      return "rollback_containment";
  }
}

export function rollbackLabel(action: ContainmentLedgerRecord): string {
  switch (rollbackCommandFor(action)) {
    case "resume_process":
      return "Resume process";
    case "remove_firewall_rule":
      return action.firewall_rule
        ? `Remove ${action.firewall_rule}`
        : "Remove firewall rule";
    case "restore_quarantine":
      return "Restore from vault";
    case "rollback_containment":
      return "Roll back";
    default:
      return "Rolled back";
  }
}

export function actionForQuarantine(
  actions: ContainmentLedgerRecord[],
  entry: QuarantineRecord,
): ContainmentLedgerRecord | undefined {
  return actions.find(
    (action) =>
      action.status === "active" &&
      action.action_kind === "quarantine_file" &&
      (action.vault_id === String(entry.id) ||
        action.target_path === entry.original_path),
  );
}

export function actionsForAlert(
  actions: ContainmentLedgerRecord[],
  alertId: number,
): ContainmentLedgerRecord[] {
  return actions.filter((action) => action.alert_id === alertId);
}
