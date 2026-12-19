import type { QuarantineRecord } from "../ipc/types";

export function restorableEntries(entries: QuarantineRecord[]): QuarantineRecord[] {
  return entries.filter((entry) => !entry.restored);
}

export function vaultLabel(entry: QuarantineRecord): string {
  return entry.restored ? "Restored" : "Isolated";
}
