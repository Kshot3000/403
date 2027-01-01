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
      (button) => button.textContent === "Alerts",
    );
    await act(async () => tab!.click());
    const technical = container.querySelector<HTMLDetailsElement>(".technical")!;
    expect(technical.open).toBe(false);
    technical.querySelector("summary")!.click();
    expect(technical.open).toBe(true);
    const panel = container.querySelector(".process-chain")!;
    expect(Array.from(panel.querySelectorAll("bdi"), (node) => node.textContent)).toEqual(chain);
    expect(panel.querySelector("li:last-child small")?.textContent).toBe("This alert");
    expect(panel.querySelector("button")).toBeNull();
    for (const other of [1, 2]) {
      await act(async () => container.querySelectorAll<HTMLButtonElement>(".list button")[other]!.click());
      expect(container.querySelector(".technical")).not.toBeNull();
      expect(container.querySelector(".process-chain")).toBeNull();
    }
  } finally {
    await act(async () => root.unmount());
    sharedMock.incidents = previous;
  }
});
