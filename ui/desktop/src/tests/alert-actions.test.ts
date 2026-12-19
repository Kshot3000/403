import { beforeEach, describe, expect, it } from "vitest";
import { removeFirewallRule, resumeProcess } from "../ipc/bridge";
import { MockBridge, sharedMock } from "../ipc/mock";
import { pendingRollback } from "../state/alerts";

describe("alert rollback actions", () => {
  beforeEach(() => {
    sharedMock.incidents = new MockBridge().incidents;
    sharedMock.quarantine = new MockBridge().quarantine;
  });

  it("resumes a suspended process and clears the pending action", async () => {
    const before = sharedMock.snapshot().incidents[0];
    expect(pendingRollback(before)).toBe("resume_process");
    const result = await resumeProcess(4242);
    const after = result.snapshot.incidents.find((row) => row.alert.pid === 4242);
    expect(after?.suspended).toBe(false);
    expect(result.detail).toContain("4242");
  });

  it("removes a 403-Block-<PID> firewall rule", async () => {
    const result = await removeFirewallRule(5100);
    const after = result.snapshot.incidents.find((row) => row.alert.pid === 5100);
    expect(after?.firewall_rule).toBeNull();
    expect(result.detail).toContain("403-Block-5100");
  });
});
