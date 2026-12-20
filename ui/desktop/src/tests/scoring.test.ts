import { expect, it } from "vitest";
import { scoringSummary } from "../state/scoring";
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
