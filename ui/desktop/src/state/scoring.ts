import type { DesktopSnapshot } from "../ipc/types";

export function scoringSummary(snapshot: Pick<DesktopSnapshot, "connected" | "scoring_health">): string {
  const health = snapshot.scoring_health;
  if (!snapshot.connected || !health) return "Scoring status unavailable.";
  const { backend, evaluations, scoring_failures: failures, last_score_failed: failed } = health;
  const reason = health.heuristic_reason;
  if (backend === "onnx" && reason != null) return "Scoring status unavailable.";
  let selection: string;
  if (backend === "onnx") {
    selection = "ONNX selected.";
  } else if (backend === "heuristic") {
    switch (reason) {
      case "model_missing":
        selection = "Local heuristic selected. No ONNX model was found at startup.";
        break;
      case "model_unavailable":
        selection = "Local heuristic selected. The ONNX model could not be loaded at startup.";
        break;
      case "heuristic_only":
        selection = "Local heuristic selected. ONNX loading was skipped.";
        break;
      default:
        selection = "Local heuristic selected.";
    }
  } else {
    return "Scoring status unavailable.";
  }
  if (!Number.isSafeInteger(evaluations) || !Number.isSafeInteger(failures) ||
      failures < 0 || failures > evaluations) return "Scoring status unavailable.";
  if (evaluations === 0 && failed === null) return `${selection} Waiting for the first evaluation.`;
  if (typeof failed !== "boolean" || (failed ? failures === 0 : failures === evaluations)) {
    return "Scoring status unavailable.";
  }
  const result = failed
    ? "Last score failed. The fallback evaluated this event in log-only mode."
    : failures > 0 ? "Scoring recovered on the latest evaluation." : "Last evaluation succeeded.";
  return `${selection} ${result} Since service start, ${failures} of ${evaluations} evaluations failed.`;
}

/** AI review is optional and off by default. Hide its controls unless it is running. */
export function reviewEnabled(snapshot: Pick<DesktopSnapshot, "review_health">): boolean {
  const state = snapshot.review_health?.state;
  return state === "waiting" || state === "reviewing" || state === "stopped";
}

export function reviewSummary(snapshot: Pick<DesktopSnapshot, "connected" | "review_health">): string {
  const health = snapshot.review_health;
  const unavailable = "Local AI review status unavailable.";
  if (!snapshot.connected || !health) return unavailable;
  const { state, queued, admission_drops: drops } = health;
  if (!Number.isSafeInteger(queued) || queued < 0 || queued > 4 ||
      !Number.isSafeInteger(drops) || drops < 0) return unavailable;
  let message: string;
  switch (state) {
    case "off":
      if (queued) return unavailable;
      message = "Local AI review is off.";
      break;
    case "stopped":
      if (queued) return unavailable;
      message = "The local AI review worker stopped.";
      break;
    case "waiting":
      message = queued ? "Waiting to review alerts." : "Waiting for an eligible alert.";
      break;
    case "reviewing":
      message = "Reviewing an alert locally.";
      break;
    default:
      return unavailable;
  }
  if (queued) message += " " + queued + " queued.";
  if (drops) message += " " + drops + " skipped before review since service start.";
  return message;
}
