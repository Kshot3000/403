import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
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
    const { container, root } = await renderApp();

    expect(container.textContent).toContain("403Service unavailable");
    expect(container.textContent).toContain("403Service");
    expect(container.textContent).toContain(String.raw`\\.\pipe\403Ipc`);
    expect(container.textContent).toContain("Not connected");
    const dashboard = Array.from(container.querySelectorAll("button")).find(
      (button) => button.textContent === "Dashboard",
    );
    await act(async () => dashboard!.click());
    expect(container.textContent).toContain("Scoring status unavailable.");
    expect(container.textContent).not.toContain("locker.exe");

    const retry = Array.from(container.querySelectorAll("button")).find(
      (button) => button.textContent === RETRY_CONNECTION_LABEL,
    );
    expect(retry).toBeTruthy();

    sharedMock.connected = true;
    await act(async () => {
      retry!.click();
    });

    expect(container.textContent).not.toContain("403Service unavailable");
    expect(container.textContent).toContain("403Service");
    expect(container.textContent).toContain("Action Required");
    expect(container.textContent).toContain("Local heuristic selected. ONNX loading was skipped. Waiting for the first evaluation.");

    await act(async () => {
      root.unmount();
    });
  });
});
