import type { DesktopSnapshot } from "../ipc/types";

export function scoringSummary(snapshot: Pick<DesktopSnapshot, "connected" | "scoring_health">): string {
  const health = snapshot.scoring_health;
  if (!snapshot.connected || !health) return "Scoring status unavailable.";
  const { backend, evaluations, scoring_failures: failures, last_score_failed: failed } = health;
  const name = backend === "onnx" ? "ONNX" : backend === "heuristic" ? "Local heuristic" : null;
  if (!name || !Number.isSafeInteger(evaluations) || !Number.isSafeInteger(failures) ||
      failures < 0 || failures > evaluations) return "Scoring status unavailable.";
  if (evaluations === 0 && failed === null) return `${name} selected. Waiting for the first evaluation.`;
  if (typeof failed !== "boolean" || (failed ? failures === 0 : failures === evaluations)) {
    return "Scoring status unavailable.";
  }
  const result = failed
    ? "Last score failed. The fallback evaluated this event in log-only mode."
    : failures > 0 ? "Scoring recovered on the latest evaluation." : "Last evaluation succeeded.";
  return `${name} selected. ${result} Since service start, ${failures} of ${evaluations} evaluations failed.`;
}
