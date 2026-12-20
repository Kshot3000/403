import { expect, it } from "vitest";
import { MockBridge } from "../ipc/mock";
import { formatRisk } from "../state/alerts";

it("keeps severity separate from missing or invalid scores", () => {
  const row = new MockBridge().incidents[0]!;
  for (const risk_score of [null, NaN, -1, 1.01]) {
    expect(formatRisk({ ...row, risk_score })).toBe("Severity · critical");
  }
});

it("identifies the original scorer even when a guardrail triggered at low risk", () => {
  const row = new MockBridge().incidents[0]!;
  row.risk_score = 0.012;
  for (const [source, label] of [
    ["onnx", "Tier 1 ONNX"],
    ["heuristic", "Tier 1 heuristic"],
    ["error_fallback", "Fallback heuristic"],
  ] as const) {
    row.alert.tier1 = { value: row.risk_score, source };
    expect(formatRisk(row)).toBe(`${label} · 1.2% · critical`);
  }
});
