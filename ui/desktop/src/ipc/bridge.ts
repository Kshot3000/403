import { sharedMock } from "./mock";
import type { DesktopSnapshot, RollbackResult } from "./types";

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
    return invoke("ui_command", { command, payload });
  }
  switch (command) {
    case "get_snapshot":
      return sharedMock.snapshot();
    case "resume_process":
      return sharedMock.resumeProcess(Number(payload.pid));
    case "remove_firewall_rule":
      return sharedMock.removeFirewallRule(Number(payload.pid));
    case "restore_quarantine":
      return sharedMock.restoreQuarantine(Number(payload.id));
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

export async function getSnapshot(): Promise<DesktopSnapshot> {
  return (await dispatch("get_snapshot")) as DesktopSnapshot;
}

export async function resumeProcess(pid: number): Promise<RollbackResult> {
  return (await dispatch("resume_process", { pid })) as RollbackResult;
}

export async function removeFirewallRule(pid: number): Promise<RollbackResult> {
  return (await dispatch("remove_firewall_rule", { pid })) as RollbackResult;
}

export async function restoreQuarantine(id: number): Promise<RollbackResult> {
  return (await dispatch("restore_quarantine", { id })) as RollbackResult;
}

export async function minimizeToTray(): Promise<DesktopSnapshot> {
  return (await dispatch("minimize_to_tray")) as DesktopSnapshot;
}

export function isTauriRuntime(): boolean {
  return tauriInvoke() !== null;
}
