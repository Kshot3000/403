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
      return "Let it run again";
    case "remove_firewall_rule":
      return action.target_ip ? `Unblock ${action.target_ip}` : "Unblock the address";
    case "restore_quarantine":
      return "Put the file back";
    case "rollback_containment":
      return "Undo";
    default:
      return "Undone";
  }
}

export function fileName(path: string): string {
  return path.split(/[\\/]/).at(-1) || path;
}

/** What 403 did, in everyday words. */
export function actionText(action: ContainmentLedgerRecord): string {
  const program = action.target_path ? fileName(action.target_path) : "a program";
  switch (action.action_kind) {
    case "suspend_process_tree":
      return `Froze ${program}`;
    case "block_outbound_ip":
      return `Blocked ${action.target_ip ?? "an internet address"} for ${program}`;
    case "quarantine_file":
      return `Moved ${program} to quarantine`;
    case "prompt_user":
      return `Warned you about ${program}`;
    default:
      return `Recorded ${program}`;
  }
}

/** Shown once 403's service has confirmed the undo. */
export function undoneText(action: ContainmentLedgerRecord): string {
  const program = action.target_path ? fileName(action.target_path) : "The program";
  switch (action.action_kind) {
    case "suspend_process_tree":
      return `${program} can run again.`;
    case "block_outbound_ip":
      return `${action.target_ip ?? "The address"} is no longer blocked.`;
    case "quarantine_file":
      return `${program} is back where it was.`;
    default:
      return "Undone.";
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
