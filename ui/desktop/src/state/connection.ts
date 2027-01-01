import type { DesktopSnapshot } from "../ipc/types";

export const RETRY_CONNECTION_LABEL = "Try again";
export const SNAPSHOT_POLL_MS = 2500;

export function isServiceDisconnected(
  snapshot: DesktopSnapshot | null,
): snapshot is DesktopSnapshot {
  return snapshot !== null && !snapshot.connected;
}

export function disconnectedBannerTitle(): string {
  return "403's service isn't running";
}

export function disconnectedBannerText(): string {
  return "Without it, 403 can't see or stop programs. It may still be starting. If this doesn't go away, restart your PC.";
}

export function disconnectedDetail(snapshot: DesktopSnapshot): string {
  return `403.exe can't reach ${snapshot.service_name} through ${snapshot.pipe_name}.`;
}
