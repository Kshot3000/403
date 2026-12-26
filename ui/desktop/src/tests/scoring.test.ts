import { expect, it } from "vitest";
import { reviewSummary, scoringSummary } from "../state/scoring";
import type { ScoringHealth } from "../ipc/types";

const health: ScoringHealth = {backend: "onnx", evaluations: 2, scoring_failures: 1, last_score_failed: true};
const display = (patch: Partial<ScoringHealth>) =>
  scoringSummary({connected: true, scoring_health: {...health, ...patch}});

it("separates backend selection, first use, fallback and recovery", () => {
  expect(display({backend: "heuristic", evaluations: 0, scoring_failures: 0, last_score_failed: null}))
    .toContain("Local heuristic selected. Waiting");
  expect(display({})).toContain("log-only");
  expect(display({last_score_failed: false})).toContain("recovered");
  expect(display({scoring_failures: 0, last_score_failed: false})).toContain("succeeded");
});

it("never claims a good score from disconnected, missing or inconsistent data", () => {
  expect(scoringSummary({connected: false, scoring_health: health})).toContain("unavailable");
  expect(scoringSummary({connected: true})).toContain("unavailable");
  for (const patch of [{evaluations: 0}, {scoring_failures: 0}, {last_score_failed: null},
    {evaluations: Number.MAX_SAFE_INTEGER + 1}]) expect(display(patch)).toContain("unavailable");
  expect(display({backend:"unknown"})).toContain("unavailable");
});

it("distinguishes local review activity from model residency and stale status", () => {
  const show = (state: "off" | "stopped" | "waiting" | "reviewing" | "unknown",
    queued = 0, admission_drops = 0, connected = true) =>
    reviewSummary({ connected, review_health: {state, queued, admission_drops} });
  expect(show("off")).toContain("is off");
  expect(show("stopped")).toContain("stopped");
  expect(show("waiting")).toContain("eligible alert");
  expect(show("reviewing", 4, 2)).toContain("Reviewing an alert locally. 4 queued. 2 skipped");
  expect(reviewSummary({connected:true})).toContain("unavailable");
  for (const result of [show("unknown"), show("off", 1), show("waiting", 5),
      show("waiting", 0, -1), show("reviewing", 1, 0, false)]) {
    expect(result).toContain("unavailable");
  }
});

it("keeps startup selection separate from the latest event outcome", () => {
  const heuristic = { backend: "heuristic", last_score_failed: false, scoring_failures: 0 } as const;
  const missing = display({ ...heuristic, heuristic_reason: "model_missing" });
  expect(missing).toContain("No ONNX model was found at startup");
  expect(missing).toContain("Last evaluation succeeded");
  const unavailable = display({ ...heuristic, heuristic_reason: "model_unavailable",
    last_score_failed: true, scoring_failures: 1 });
  expect(unavailable).toContain("could not be loaded");
  expect(unavailable).toContain("log-only");
  expect(display({ ...heuristic, heuristic_reason: "heuristic_only" })).toContain("loading was skipped");
  expect(display({ ...heuristic, heuristic_reason: "unknown" })).toBe(display(heuristic));
  expect(display({ heuristic_reason: "model_missing" })).toBe("Scoring status unavailable.");
});
