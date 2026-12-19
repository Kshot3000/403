import { beforeEach, describe, expect, it } from "vitest";
import { restoreQuarantine } from "../ipc/bridge";
import { MockBridge, sharedMock } from "../ipc/mock";
import { restorableEntries, vaultLabel } from "../state/quarantine";

describe("quarantine restore state", () => {
  beforeEach(() => {
    sharedMock.incidents = new MockBridge().incidents;
    sharedMock.quarantine = new MockBridge().quarantine;
  });

  it("marks a vault entry restored and drops it from the pending list", async () => {
    expect(restorableEntries(sharedMock.quarantine)).toHaveLength(1);
    const result = await restoreQuarantine(11);
    expect(result.snapshot.quarantine[0]?.restored).toBe(true);
    expect(vaultLabel(result.snapshot.quarantine[0]!)).toBe("Restored");
    expect(restorableEntries(result.snapshot.quarantine)).toHaveLength(0);
    expect(result.detail).toContain(String.raw`C:\ProgramData\403\Vault`);
  });
});
