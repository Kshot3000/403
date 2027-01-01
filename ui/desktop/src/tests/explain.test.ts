import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { ContainmentLedgerRecord } from "../ipc/types";
import { alertTitle, explainAlert, explainResponse } from "../state/explain";

const service = resolve(process.cwd(), "../../starter_scaffold/crates/service/src");
const fallback = explainAlert({ rule_id: "not_a_rule", summary: "" });

const action = (over: Partial<ContainmentLedgerRecord>): ContainmentLedgerRecord => ({
  action_id: "a1",
  alert_id: 1,
  event_id: "e1",
  action_kind: "suspend_process_tree",
  target_pid: 42,
  target_ip: null,
  target_path: null,
  vault_id: null,
  firewall_rule: null,
  timestamp_utc: "2026-12-28T00:00:00Z",
  status: "active",
  rollback_at_utc: null,
  rollback_error: null,
  rollback_handle: "{}",
  ...over,
});

describe("explainAlert", () => {
  it("covers every rule the service can raise", () => {
    const rules = [
      ...readFileSync(`${service}/guardrails.rs`, "utf8").matchAll(/Self::\w+ => "([a-z_]+_[a-z_]+)"/g),
      ...readFileSync(`${service}/pipeline.rs`, "utf8").matchAll(/rule_id: "([a-z0-9_]+)"/g),
      ...readFileSync(`${service}/file_scan.rs`, "utf8").matchAll(/RULE_ID: &str = "([a-z_]+)"/g),
    ].map((match) => match[1]!);
    expect(rules.length).toBeGreaterThanOrEqual(7);
    for (const rule_id of rules) {
      expect(explainAlert({ rule_id, summary: "" }).what, rule_id).not.toBe(fallback.what);
      expect(alertTitle({ rule_id, summary: "", image_name: "a.exe" }), rule_id).not.toContain("matched a safety rule");
    }
  });

  it("separates deleted backups from opened sign-in details", () => {
    const explain = (summary: string) => explainAlert({ rule_id: "credential_access", summary }).what;
    const backups = explain("Process invoked vssadmin delete shadows");
    const signIn = explain("Process opened a handle to lsass.exe");
    const both = explain("Process opened an lsass.exe handle and invoked vssadmin delete shadows");
    expect(backups).toContain("backup");
    expect(backups).not.toContain("sign-in");
    expect(signIn).toContain("sign-in");
    expect(signIn).not.toContain("backup");
    expect(both).toContain("backup");
    expect(both).toContain("sign-in");
  });
});

describe("explainResponse", () => {
  it("claims an action only when the ledger shows it is active", () => {
    expect(explainResponse([])).toBe("403 recorded this and didn't stop anything.");
    expect(explainResponse([action({})])).toContain("paused the program");
    const undone = explainResponse([action({ status: "rolled_back" })]);
    expect(undone).toContain("you let it continue");
    expect(undone).not.toContain("undo this below");
    const unblocked = explainResponse([action({ action_kind: "block_outbound_ip", status: "rolled_back" })]);
    expect(unblocked).toContain("No action is active");
  });
});
