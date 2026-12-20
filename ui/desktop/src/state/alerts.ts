import type { ContainmentLedgerRecord, IncidentRecord } from "../ipc/types";
import { actionsForAlert, rollbackCommandFor } from "./containment";

export function pendingRollback(incident: IncidentRecord): string | null {
  if (incident.suspended && incident.alert.pid !== null) {
    return "resume_process";
  }
  if (incident.firewall_rule) {
    return "remove_firewall_rule";
  }
  if (incident.quarantine_id !== null) {
    return "restore_quarantine";
  }
  return null;
}

export function pendingLedgerRollback(
  incident: IncidentRecord,
  actions: ContainmentLedgerRecord[],
): ContainmentLedgerRecord | null {
  const pending = actionsForAlert(actions, incident.alert.id).find(
    (action) => rollbackCommandFor(action) !== null,
  );
  return pending ?? null;
}

export function formatRisk(score: number): string {
  return `${Math.round(score * 100)}%`;
}
