import { beforeEach, describe, expect, it } from "vitest";
import { removeFirewallRule, resumeProcess } from "../ipc/bridge";
import { RollbackRejectedError } from "../ipc/errors";
import { MockBridge, sharedMock } from "../ipc/mock";
import { pendingLedgerRollback, pendingRollback } from "../state/alerts";
import { rollbackCommandFor } from "../state/containment";

describe("alert rollback actions", () => {
  beforeEach(() => {
    const seed = new MockBridge();
    sharedMock.connected = true;
    sharedMock.incidents = seed.incidents;
    sharedMock.quarantine = seed.quarantine;
    sharedMock.containmentActions = seed.containmentActions;
  });

  it("resumes a suspended process by ledger action_id", async () => {
    const before = sharedMock.snapshot();
    expect(pendingRollback(before.incidents[0]!)).toBe("resume_process");
    expect(pendingLedgerRollback(before.incidents[0]!, before.containment_actions)?.action_id).toBe(
      "act-suspend-4242",
    );
    const result = await resumeProcess("act-suspend-4242");
    const after = result.snapshot.incidents.find((row) => row.alert.pid === 4242);
    expect(after?.suspended).toBe(false);
    expect(result.action.status).toBe("rolled_back");
    expect(result.detail).toContain("act-suspend-4242");
  });

  it("removes a 403-Block-<PID> firewall rule by action_id", async () => {
    const result = await removeFirewallRule("act-fw-5100");
    const after = result.snapshot.incidents.find((row) => row.alert.pid === 5100);
    expect(after?.firewall_rule).toBeNull();
    expect(result.action.firewall_rule).toBe("403-Block-5100");
    expect(result.detail).toContain("act-fw-5100");
  });

  it("rejects a mismatched rollback with a structured IpcRollbackError", async () => {
    await expect(resumeProcess("act-fw-5100")).rejects.toBeInstanceOf(RollbackRejectedError);
    try {
      await resumeProcess("act-fw-5100");
    } catch (err) {
      expect(err).toBeInstanceOf(RollbackRejectedError);
      expect((err as RollbackRejectedError).code).toBe("kind_mismatch");
    }
    const firewall = sharedMock.containmentActions.find((row) => row.action_id === "act-fw-5100");
    expect(rollbackCommandFor(firewall!)).toBe("remove_firewall_rule");
  });
});
