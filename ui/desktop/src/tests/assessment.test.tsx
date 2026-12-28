import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it } from "vitest";
import App from "../App";
import { MockBridge, sharedMock } from "../ipc/mock";

it("keeps alert evidence visible and model text inert, with no false pending state", async () => {
  const original = sharedMock.incidents;
  const seed = new MockBridge();
  const text = "<button>Untrusted suggestion</button>";
  seed.incidents[0]!.tier2_summary = text;
  seed.incidents[1]!.tier2_summary = null;
  seed.incidents[1]!.tier2_verdict = null;
  sharedMock.incidents = seed.incidents;
  const container = document.createElement("div");
  const root = createRoot(container);
  try {
    await act(async () => root.render(<App />));
    const tab = Array.from(container.querySelectorAll<HTMLButtonElement>("nav button")).find(
      (button) => button.textContent === "Alerts & Rollback",
    );
    await act(async () => tab!.click());
    const rows = container.querySelectorAll(".incident");
    expect(rows[0]!.textContent).toContain(seed.incidents[0]!.alert.summary);
    const note = rows[0]!.querySelector(".advisory")!;
    expect(note.textContent).toContain(text);
    expect(note.querySelector("button")).toBeNull();
    expect(rows[1]!.querySelector(".advisory")).toBeNull();
    expect(rows[1]!.textContent).not.toContain("AI");
    expect(rows[1]!.textContent).not.toContain("pending");
  } finally {
    await act(async () => root.unmount());
    sharedMock.incidents = original;
  }
});
