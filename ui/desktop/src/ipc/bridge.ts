import { parseInvokeError } from "./errors";
import { guardMock } from "./guardMock";
import { sharedMock } from "./mock";
import type {
  AlertTree,
  ChatAction,
  ChatStatus,
  ContainmentLedgerRecord,
  DesktopSnapshot,
  RollbackResult,
} from "./types";
import type { GuardAsk, GuardView } from "../state/guard";

type InvokeFn = (
  command: string,
  args?: Record<string, unknown>,
) => Promise<unknown>;

function tauriInvoke(): InvokeFn | null {
  const runtime = globalThis as typeof globalThis & {
    __TAURI_INTERNALS__?: { invoke?: InvokeFn };
  };
  return runtime.__TAURI_INTERNALS__?.invoke ?? null;
}

async function dispatch(
  command: string,
  payload: Record<string, unknown> = {},
): Promise<unknown> {
  const invoke = tauriInvoke();
  if (invoke) {
    try {
      return await invoke("ui_command", { command, payload });
    } catch (err) {
      parseInvokeError(err);
    }
  }
  switch (command) {
    case "get_alert_tree": {
      const row = sharedMock.incidents.find(({ alert }) =>
        alert.id === payload.alert_id && alert.event_id === payload.event_id,
      );
      if (!sharedMock.connected || !row?.alert.image_name) return null;
      return {
        nodes: [
          { image_name: row.alert.image_name, parent: null },
          { image_name: "helper.exe", parent: 0 },
          { image_name: "worker.exe", parent: 1 },
        ],
        partial: false,
      };
    }
    case "set_assessments_hidden":
      if (typeof payload.hidden !== "boolean") throw new Error("Invalid visibility preference");
      sharedMock.assessmentsHidden = payload.hidden;
      return sharedMock.snapshot();
    case "get_snapshot":
      return sharedMock.snapshot();
    case "list_containment_actions":
      return sharedMock.listContainmentActions(Number(payload.limit ?? 50));
    case "rollback_containment":
      return sharedMock.rollbackContainment(String(payload.action_id));
    case "resume_process":
      return sharedMock.resumeProcess(String(payload.action_id));
    case "remove_firewall_rule":
      return sharedMock.removeFirewallRule(String(payload.action_id));
    case "restore_quarantine":
      return sharedMock.restoreQuarantine(String(payload.action_id));
    case "minimize_to_tray":
      sharedMock.windowMode = "hidden_to_tray";
      return sharedMock.snapshot();
    case "restore_from_tray":
      sharedMock.windowMode = "visible";
      return sharedMock.snapshot();
    default:
      throw new Error(`unknown command ${command}`);
  }
}

export async function setAssessmentsHidden(hidden: boolean): Promise<DesktopSnapshot> {
  const snapshot = await dispatch("set_assessments_hidden", { hidden }) as DesktopSnapshot;
  if (snapshot.assessments_hidden !== hidden) throw new Error("Visibility change unconfirmed");
  return snapshot;
}

export async function getSnapshot(): Promise<DesktopSnapshot> {
  return (await dispatch("get_snapshot")) as DesktopSnapshot;
}

export async function listContainmentActions(
  limit = 50,
): Promise<ContainmentLedgerRecord[]> {
  return (await dispatch("list_containment_actions", { limit })) as ContainmentLedgerRecord[];
}

export async function rollbackContainment(actionId: string): Promise<RollbackResult> {
  return (await dispatch("rollback_containment", { action_id: actionId })) as RollbackResult;
}

export async function resumeProcess(actionId: string): Promise<RollbackResult> {
  return (await dispatch("resume_process", { action_id: actionId })) as RollbackResult;
}

export async function removeFirewallRule(actionId: string): Promise<RollbackResult> {
  return (await dispatch("remove_firewall_rule", { action_id: actionId })) as RollbackResult;
}

export async function restoreQuarantine(actionId: string): Promise<RollbackResult> {
  return (await dispatch("restore_quarantine", { action_id: actionId })) as RollbackResult;
}

export async function minimizeToTray(): Promise<DesktopSnapshot> {
  return (await dispatch("minimize_to_tray")) as DesktopSnapshot;
}

export function isTauriRuntime(): boolean {
  return tauriInvoke() !== null;
}

export async function getAlertTree(id: number, event: string): Promise<AlertTree | null> {
  return (await dispatch("get_alert_tree", { alert_id: id, event_id: event })) as AlertTree | null;
}

export async function chatCommand(
  action: ChatAction,
  question?: { system: string; user: string },
): Promise<ChatStatus> {
  const invoke = tauriInvoke();
  if (invoke) return (await invoke("chat_command", { action, question })) as ChatStatus;
  return sharedMock.chat(action);
}

export async function guardCommand<T = GuardView>(ask: GuardAsk): Promise<T> {
  const invoke = tauriInvoke();
  return (invoke ? await invoke("guard_command", { ask }) : guardMock.answer(ask)) as T;
}

/** Starts a harmless program that acts like the first step of ransomware. */
export async function guardTest(): Promise<void> {
  const invoke = tauriInvoke();
  if (!invoke) throw new Error("The test needs the installed app.");
  await invoke("guard_test");
}
