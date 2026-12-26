import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import App from "../App";
import * as bridge from "../ipc/bridge";
import { sharedMock } from "../ipc/mock";
import { SNAPSHOT_POLL_MS } from "../state/connection";

afterEach(() => {
  sharedMock.assessmentsHidden = false;
  vi.restoreAllMocks();
  vi.useRealTimers();
});

it("keeps assessments hidden across a late poll and restores them only on request", async () => {
  vi.useFakeTimers();
  const container = document.createElement("div");
  const root = createRoot(container);
  const tab = async (name: string) => {
    const button = Array.from(container.querySelectorAll("nav button")).find(
      (node) => node.textContent === name,
    ) as HTMLButtonElement;
    await act(async () => button.click());
  };
  const toggle = () => container.querySelector<HTMLInputElement>(".assessment-preference input")!;
  try {
    await act(async () => root.render(<App />));
    const old = sharedMock.snapshot();
    let resolvePoll!: (value: typeof old) => void;
    const pending = new Promise<typeof old>((resolve) => { resolvePoll = resolve; });
    vi.spyOn(bridge, "getSnapshot").mockReturnValueOnce(pending);
    await act(async () => vi.advanceTimersByTimeAsync(SNAPSHOT_POLL_MS));
    await tab("Offline / Models");
    await act(async () => toggle().click());
    expect(toggle().checked).toBe(true);
    await act(async () => resolvePoll(old));
    expect(toggle().checked).toBe(true);
    await tab("Alerts & Rollback");
    expect(container.querySelector(".advisory")).toBeNull();
    expect(container.textContent).not.toContain(old.incidents[0]!.tier2_summary!);
    expect(container.textContent).toContain(old.incidents[0]!.alert.summary);
    expect(container.querySelector(".ledger-row button")).not.toBeNull();
    expect(container.textContent).toContain("AI assessments are hidden");
    expect(container.textContent).not.toContain("No local AI assessment available");
    await tab("Offline / Models");
    await act(async () => toggle().click());
    await tab("Alerts & Rollback");
    expect(container.textContent).toContain(old.incidents[0]!.tier2_summary!);
  } finally {
    await act(async () => root.unmount());
  }
});

it("never confirms a visibility setting that the native client did not acknowledge", async () => {
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke: async () => sharedMock.snapshot() });
  try {
    await expect(bridge.setAssessmentsHidden(true)).rejects.toThrow("unconfirmed");
  } finally {
    vi.unstubAllGlobals();
  }
});
