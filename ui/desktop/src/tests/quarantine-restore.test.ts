import { beforeEach, describe, expect, it } from "vitest";
import { restoreQuarantine } from "../ipc/bridge";
import { MockBridge, sharedMock } from "../ipc/mock";
import { actionForQuarantine } from "../state/containment";
import { restorableEntries, vaultLabel } from "../state/quarantine";

describe("quarantine restore state", () => {
  beforeEach(() => {
    const seed = new MockBridge();
    sharedMock.connected = true;
    sharedMock.incidents = seed.incidents;
    sharedMock.quarantine = seed.quarantine;
    sharedMock.containmentActions = seed.containmentActions;
  });

  it("marks a vault entry restored through the ledger action_id", async () => {
    expect(restorableEntries(sharedMock.quarantine)).toHaveLength(1);
    const action = actionForQuarantine(
      sharedMock.containmentActions,
      sharedMock.quarantine[0]!,
    );
    expect(action?.action_id).toBe("act-q-11");
    const result = await restoreQuarantine(action!.action_id);
    expect(result.snapshot.quarantine[0]?.restored).toBe(true);
    expect(vaultLabel(result.snapshot.quarantine[0]!)).toBe("Restored");
    expect(restorableEntries(result.snapshot.quarantine)).toHaveLength(0);
    expect(result.action.action_id).toBe("act-q-11");
    expect(result.snapshot.vault_dir).toBe(String.raw`C:\ProgramData\403\Vault`);
  });
});
