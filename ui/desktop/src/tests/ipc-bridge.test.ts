import { beforeEach, describe, expect, it } from "vitest";
import { getSnapshot, isTauriRuntime } from "../ipc/bridge";
import { MockBridge, sharedMock } from "../ipc/mock";

describe("IPC bridge", () => {
  beforeEach(() => {
    sharedMock.connected = true;
    sharedMock.windowMode = "visible";
    sharedMock.incidents = new MockBridge().incidents;
    sharedMock.quarantine = new MockBridge().quarantine;
  });

  it("returns canonical identifiers from the mock snapshot", async () => {
    const snapshot = await getSnapshot();
    expect(isTauriRuntime()).toBe(false);
    expect(snapshot.ui_binary).toBe("403.exe");
    expect(snapshot.service_name).toBe("403Service");
    expect(snapshot.pipe_name).toBe(String.raw`\\.\pipe\403Ipc`);
    expect(snapshot.vault_dir).toBe(String.raw`C:\ProgramData\403\Vault`);
    expect(snapshot.incidents[0]?.risk_score).toBeGreaterThanOrEqual(0.65);
    expect(snapshot.incidents[0]?.tier2_verdict).toBe("malicious");
  });
});
