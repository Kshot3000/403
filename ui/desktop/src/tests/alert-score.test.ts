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
    ["file_model", "File model"],
  ] as const) {
    row.alert.tier1 = { value: row.risk_score, source };
    expect(formatRisk(row)).toBe(`${label} · 1.2% · critical`);
  }
});

it("keeps displayed scores on the correct side of classifier thresholds", () => {
  const row = new MockBridge().incidents[0]!;
  for (const [value, display] of [
    [0, "0%"],
    [0.0002, "<0.1%"],
    [0.6499999, "<65%"],
    [0.65, "65%"],
    [0.8499999, "<85%"],
    [0.85, "85%"],
    [0.9997, "<100%"],
    [1, "100%"],
  ] as const) {
    row.risk_score = value;
    row.alert.tier1 = { value, source: "onnx" };
    expect(formatRisk(row)).toBe(`Tier 1 ONNX · ${display} · critical`);
  }
});
