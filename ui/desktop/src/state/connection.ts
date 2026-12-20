import type { DesktopSnapshot } from "../ipc/types";

export const RETRY_CONNECTION_LABEL = "Retry connection";
export const SNAPSHOT_POLL_MS = 2500;

export function isServiceDisconnected(
  snapshot: DesktopSnapshot | null,
): snapshot is DesktopSnapshot {
  return snapshot !== null && !snapshot.connected;
}

export function disconnectedBannerTitle(): string {
  return "403Service unavailable";
}

export function disconnectedBannerText(snapshot: DesktopSnapshot): string {
  return (
    `${snapshot.service_name} is unavailable. 403.exe cannot reach ` +
    `${snapshot.pipe_name}. Live alerts and quarantine stay hidden until the ` +
    `local named pipe reconnects.`
  );
}
