import { beforeEach, describe, expect, it } from "vitest";
import { getSnapshot, isTauriRuntime, listContainmentActions } from "../ipc/bridge";
import { MockBridge, sharedMock } from "../ipc/mock";
import { ledgerTargetLabel } from "../state/containment";

describe("IPC bridge", () => {
  beforeEach(() => {
    const seed = new MockBridge();
    sharedMock.connected = true;
    sharedMock.windowMode = "visible";
    sharedMock.incidents = seed.incidents;
    sharedMock.quarantine = seed.quarantine;
    sharedMock.containmentActions = seed.containmentActions;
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

  it("lists the containment ledger with action_id, kind, status, and targets", async () => {
    const actions = await listContainmentActions(10);
    const snapshot = await getSnapshot();
    expect(snapshot.containment_actions).toHaveLength(actions.length);
    const suspend = actions.find((action) => action.action_id === "act-suspend-4242");
    expect(suspend?.action_kind).toBe("suspend_process_tree");
    expect(suspend?.status).toBe("active");
    expect(suspend?.target_pid).toBe(4242);
    expect(ledgerTargetLabel(suspend!)).toContain("PID 4242");
    const firewall = actions.find((action) => action.action_id === "act-fw-5100");
    expect(firewall?.firewall_rule).toBe("403-Block-5100");
    expect(firewall?.target_ip).toBe("198.51.100.24");
    const quarantine = actions.find((action) => action.action_id === "act-q-11");
    expect(quarantine?.target_path).toBe(String.raw`C:\Users\Public\dropper.exe`);
    expect(quarantine?.timestamp_utc).toBe("2026-12-19T07:08:01Z");
  });
});
