import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { guardMock } from "../ipc/guardMock";
import { MockBridge, sharedMock } from "../ipc/mock";
import { RETRY_CONNECTION_LABEL } from "../state/connection";

function resetMock() {
  const seed = new MockBridge();
  sharedMock.connected = true;
  sharedMock.windowMode = "visible";
  sharedMock.incidents = seed.incidents;
  sharedMock.quarantine = seed.quarantine;
  sharedMock.containmentActions = seed.containmentActions;
}

async function renderApp(): Promise<{ container: HTMLDivElement; root: Root }> {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  await act(async () => {
    root.render(<App />);
  });
  return { container, root };
}

describe("disconnected banner UX", () => {
  beforeEach(() => {
    resetMock();
  });

  afterEach(() => {
    document.body.innerHTML = "";
  });

  it("shows the offline banner and retries into a live snapshot", async () => {
    sharedMock.connected = false;
    // A case the AI guard still holds would take the page instead.
    const cases = guardMock.view.guard!.cases;
    guardMock.view.guard!.cases = [];
    const { container, root } = await renderApp();

    expect(container.textContent).toContain("403's service isn't running");
    expect(container.textContent).toContain("403Service");
    expect(container.textContent).toContain(String.raw`\\.\pipe\403Ipc`);
    expect(container.textContent).toContain("Not connected");
    const open = async (name: string) => act(async () => {
      Array.from(container.querySelectorAll("button")).find((button) => button.textContent === name)!.click();
    });
    await open("Settings");
    expect(container.textContent).toContain("Scoring status unavailable.");
    // An empty list would read as "no alerts", so the page says why there is none.
    await open("Alerts");
    expect(container.textContent).not.toContain("locker.exe");
    expect(container.textContent).not.toContain("No alerts");

    const retry = Array.from(container.querySelectorAll("button")).find(
      (button) => button.textContent === RETRY_CONNECTION_LABEL,
    );
    expect(retry).toBeTruthy();

    sharedMock.connected = true;
    await act(async () => {
      retry!.click();
    });

    expect(container.textContent).not.toContain("403's service isn't running");
    expect(container.textContent).toContain("locker.exe");
    await open("Settings");
    expect(container.textContent).toContain("Action Required");
    expect(container.textContent).toContain("under the MIT License");
    expect(container.textContent).toContain("without any warranty");
    expect(container.textContent).toContain("Local heuristic selected. ONNX loading was skipped. Waiting for the first evaluation.");

    guardMock.view.guard!.cases = cases;
    await act(async () => {
      root.unmount();
    });
  });
});
