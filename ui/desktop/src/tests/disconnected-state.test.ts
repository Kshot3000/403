import { beforeEach, describe, expect, it } from "vitest";
import { getSnapshot } from "../ipc/bridge";
import { MockBridge, sharedMock } from "../ipc/mock";
import {
  disconnectedBannerText,
  disconnectedBannerTitle,
  isServiceDisconnected,
  RETRY_CONNECTION_LABEL,
} from "../state/connection";

function resetMock() {
  const seed = new MockBridge();
  sharedMock.connected = true;
  sharedMock.windowMode = "visible";
  sharedMock.incidents = seed.incidents;
  sharedMock.quarantine = seed.quarantine;
  sharedMock.containmentActions = seed.containmentActions;
}

describe("disconnected service state", () => {
  beforeEach(() => {
    resetMock();
  });

  it("waits for scoring evidence on an empty connected feed", () => {
    const preview = new MockBridge();
    preview.incidents = [];
    preview.containmentActions = [];
    const snapshot = preview.snapshot();
    expect(snapshot.tray_state).toBe("awaiting_score");
    expect(snapshot.protection_label).toBe("Waiting for first score");
  });

  it("returns an explicit disconnected snapshot with no fake alerts", async () => {
    sharedMock.connected = false;
    const snapshot = await getSnapshot();
    expect(isServiceDisconnected(snapshot)).toBe(true);
    expect(snapshot.connected).toBe(false);
    expect(snapshot.tray_state).toBe("disconnected");
    expect(snapshot.protection_label).toBe("Not connected");
    expect(snapshot.service_name).toBe("403Service");
    expect(snapshot.pipe_name).toBe(String.raw`\\.\pipe\403Ipc`);
    expect(snapshot.incidents).toEqual([]);
    expect(snapshot.quarantine).toEqual([]);
    expect(snapshot.containment_actions).toEqual([]);
    expect(snapshot.alert_count).toBe(0);
  });

  it("names 403Service and the named pipe in the offline banner", async () => {
    sharedMock.connected = false;
    const snapshot = await getSnapshot();
    expect(disconnectedBannerTitle()).toBe("403Service unavailable");
    expect(disconnectedBannerText(snapshot)).toContain("403Service");
    expect(disconnectedBannerText(snapshot)).toContain(String.raw`\\.\pipe\403Ipc`);
    expect(RETRY_CONNECTION_LABEL).toBe("Retry connection");
  });

  it("retry connection restores the live snapshot after the service returns", async () => {
    sharedMock.connected = false;
    const down = await getSnapshot();
    expect(down.connected).toBe(false);
    expect(down.incidents).toHaveLength(0);

    sharedMock.connected = true;
    const up = await getSnapshot();
    expect(up.connected).toBe(true);
    expect(up.tray_state).not.toBe("disconnected");
    expect(up.incidents.length).toBeGreaterThan(0);
    expect(up.containment_actions.some((action) => action.action_id === "act-q-11")).toBe(
      true,
    );
  });
});
