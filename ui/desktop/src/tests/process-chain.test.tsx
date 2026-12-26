import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it } from "vitest";
import App from "../App";
import { MockBridge, sharedMock } from "../ipc/mock";

it("shows ordered event-time ancestry as inert text and omits missing or mismatched chains", async () => {
  const previous = sharedMock.incidents;
  const seed = new MockBridge();
  const chain = ["<button>fixture</button>", "helper.exe", "helper.exe", "locker.exe"];
  seed.incidents[0]!.alert.lineage = chain;
  seed.incidents[1]!.alert.lineage = ["parent.exe", "wrong.exe"];
  delete seed.incidents[2]!.alert.lineage;
  sharedMock.incidents = seed.incidents;
  const container = document.createElement("div");
  const root = createRoot(container);
  try {
    await act(async () => root.render(<App />));
    const tab = Array.from(container.querySelectorAll<HTMLButtonElement>("nav button")).find(
      (button) => button.textContent === "Alerts & Rollback",
    );
    await act(async () => tab!.click());
    const panels = container.querySelectorAll<HTMLDetailsElement>(".process-chain");
    expect(panels.length).toBe(1);
    const panel = panels[0]!;
    expect(panel.open).toBe(false);
    panel.querySelector("summary")!.click();
    expect(panel.open).toBe(true);
    expect(Array.from(panel.querySelectorAll("bdi"), (node) => node.textContent)).toEqual(chain);
    expect(panel.querySelector("li:last-child small")?.textContent).toBe("Alert process");
    expect(panel.querySelector("button")).toBeNull();
  } finally {
    await act(async () => root.unmount());
    sharedMock.incidents = previous;
  }
});
