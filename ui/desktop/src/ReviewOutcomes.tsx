import type { DesktopSnapshot } from "./ipc/types";

type Snapshot = Pick<DesktopSnapshot, "connected" | "review_health">;

const counts = [
  ["published", "Advisories produced"],
  ["expired", "Timed out"],
  ["unavailable", "No usable verdict"],
  ["rejected", "Rejected at validation"],
  ["backpressure", "Skipped because the results queue was full"],
] as const;

function validCount(value: number) {
  return Number.isSafeInteger(value) && value >= 0;
}

export function ReviewOutcomes({ snapshot }: { snapshot: Snapshot }) {
  const health = snapshot.review_health;
  const totals = health?.outcomes;
  if (!snapshot.connected || !health || !totals ||
      !["waiting", "reviewing", "stopped"].includes(health.state) ||
      !validCount(health.admission_drops) || !validCount(health.queued) ||
      health.queued > 4 || (health.state === "stopped" && health.queued !== 0) ||
      !counts.every(([key]) => validCount(totals[key]))) return null;

  return (
    <details className="review-outcomes">
      <summary>Review outcomes · {totals.published} {totals.published === 1 ? "advisory" : "advisories"} produced</summary>
      <dl>
        {counts.map(([key, label]) => (
          <div key={key}>
            <dt>{label}</dt>
            <dd>{totals[key]}</dd>
          </div>
        ))}
      </dl>
      <p className="meta">
        Counts reset when local review restarts. The five-second limit includes time in the queue.
        Advisories cannot trigger containment.
      </p>
    </details>
  );
}
