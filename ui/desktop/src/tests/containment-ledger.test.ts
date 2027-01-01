import { beforeEach, describe, expect, it } from "vitest";
import { rollbackContainment, resumeProcess } from "../ipc/bridge";
import {
  formatRollbackBanner,
  parseRollbackRejected,
  RollbackRejectedError,
} from "../ipc/errors";
import { MockBridge, sharedMock } from "../ipc/mock";
import {
  activeLedgerActions,
  ledgerTargetLabel,
  rollbackLabel,
} from "../state/containment";

describe("containment ledger display and rollback errors", () => {
  it("keeps uncertain outcomes distinct from rejection without echoing diagnostics", () => {
    expect(formatRollbackBanner({
      action_id: "synthetic-id",
      code: "outcome_unknown",
      message: "private diagnostic",
    })).toBe("403 can't tell whether that was undone. Look under Everything 403 did before you try again.");
  });

  beforeEach(() => {
    const seed = new MockBridge();
    sharedMock.connected = true;
    sharedMock.incidents = seed.incidents;
    sharedMock.quarantine = seed.quarantine;
    sharedMock.containmentActions = seed.containmentActions;
  });

  it("exposes active ledger rows for the console", () => {
    const active = activeLedgerActions(sharedMock.containmentActions);
    expect(active.map((action) => action.action_id)).toEqual([
      "act-suspend-4242",
      "act-fw-4242",
      "act-fw-5100",
      "act-q-11",
    ]);
    expect(ledgerTargetLabel(active[2]!)).toContain("403-Block-5100");
    expect(rollbackLabel(active[0]!)).toBe("Let it run again");
  });

  it("rolls back by action_id and then returns already_rolled_back", async () => {
    const first = await rollbackContainment("act-suspend-4242");
    expect(first.action.status).toBe("rolled_back");
    expect(first.action.rollback_at_utc).toBeTruthy();
    await expect(resumeProcess("act-suspend-4242")).rejects.toMatchObject({
      name: "RollbackRejectedError",
      code: "already_rolled_back",
      action_id: "act-suspend-4242",
    });
  });

  it("parses structured RollbackRejected payloads into banners", () => {
    const parsed = parseRollbackRejected(
      JSON.stringify({
        op: "rollback_rejected",
        error: {
          action_id: "missing",
          code: "unknown_action",
          message: "unknown containment action id missing",
        },
      }),
    );
    expect(parsed?.code).toBe("unknown_action");
    expect(formatRollbackBanner(parsed!)).toBe(
      "403 couldn't undo that: unknown containment action id missing (unknown_action, missing)",
    );
    const thrown = new RollbackRejectedError(parsed!);
    expect(thrown.toIpcError().action_id).toBe("missing");
  });
});
