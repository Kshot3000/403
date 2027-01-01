import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { AlertTreeView } from "../AlertTreeView";
import { MockBridge } from "../ipc/mock";
import * as bridge from "../ipc/bridge";

it("checks descendants only on demand and drops stale or invalid snapshots", async () => {
  const alert = new MockBridge().incidents[0]!.alert;
  const nodes = [
    { image_name: alert.image_name!, parent: null },
    { image_name: "<button>helper.exe</button>", parent: 0 },
    { image_name: "worker.exe", parent: 1 },
  ];
  const get = vi.spyOn(bridge, "getAlertTree").mockResolvedValueOnce({ nodes, partial: true })
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce({ nodes: [nodes[0]!, { image_name: "cycle", parent: 1 }], partial: false });
  const container = document.createElement("div");
  const root = createRoot(container);
  const click = (i: number) => act(async () => container.querySelectorAll("button")[i]!.click());
  try {
    await act(async () => root.render(<AlertTreeView alert={alert} />));
    expect(get).not.toHaveBeenCalled();
    await click(0);
    expect(get).toHaveBeenCalledWith(alert.id, alert.event_id);
    expect(container.textContent).toContain("Some programs are missing");
    expect(container.querySelector("li li li bdi")?.textContent).toBe("worker.exe");
    expect(container.querySelector("li button")).toBeNull();
    for (let i = 0; i < 2; i++) {
      await click(1);
      expect(container.textContent).toContain("403 no longer has this");
      expect(container.querySelector("ul")).toBeNull();
    }
    let finish!: () => void;
    get.mockImplementationOnce(() => new Promise(resolve => {
      finish = () => resolve({ nodes, partial: false });
    }));
    await click(1);
    await click(0);
    await act(async () => finish());
    expect(container.textContent).toBe("See what it started");
  } finally {
    await act(async () => root.unmount());
    get.mockRestore();
  }
});
