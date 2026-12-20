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

export function formatRisk({ alert, risk_score: score }: IncidentRecord): string {
  if (score === null || !Number.isFinite(score) || score < 0 || score > 1) {
    return `Severity · ${alert.severity}`;
  }
  const labels = {
    onnx: "Tier 1 ONNX",
    heuristic: "Tier 1 heuristic",
    error_fallback: "Fallback heuristic",
    other: "Tier 1",
  };
  const source = labels[alert.tier1?.source ?? "other"];
  return `${source} · ${Math.round(score * 1000) / 10}% · ${alert.severity}`;
}
