import type { ContainmentLedgerRecord, DesktopSnapshot } from "../ipc/types";
import { useScene } from "../scene";
import { actionForQuarantine, fileName } from "../state/containment";
import { restorableEntries, vaultLabel } from "../state/quarantine";
import { clock } from "../state/time";

export function Quarantine({ snapshot, onRestore }: { snapshot: DesktopSnapshot; onRestore: (action: ContainmentLedgerRecord) => void }) {
  const held = restorableEntries(snapshot.quarantine).length;
  useScene("quarantine", held ? "frozen" : "watching", false);
  return (
    <div className="page vault">
      <section className="hero">
        <h1>{held === 0 ? "Nothing in quarantine" : held === 1 ? "1 file locked away" : `${held} files locked away`}</h1>
        <p className="lead">
          {held === 0
            ? "When 403 takes a harmful file out of action, it goes here."
            : `403 encrypted ${held === 1 ? "it, so it" : "them, so they"} can't run. Put a file back only if you know it and trust where it came from.`}
        </p>
      </section>
      {snapshot.quarantine.length > 0 && (
        <section className="glass" aria-label="Files">
          {snapshot.quarantine.map((entry) => {
            const action = actionForQuarantine(snapshot.containment_actions, entry);
            return (
              <article className="row vault-row" key={entry.id}>
                <div>
                  <p><strong><bdi>{fileName(entry.original_path)}</bdi></strong></p>
                  <p className="meta"><bdi>{entry.original_path}</bdi></p>
                  <p className="meta">{vaultLabel(entry)} · {clock(entry.quarantined_at_utc)}</p>
                  <details className="technical">
                    <summary>Technical details</summary>
                    <dl className="program">
                      <div><dt>SHA-256</dt><dd>{entry.sha256}</dd></div>
                      <div><dt>Stored as</dt><dd>{entry.vault_path}</dd></div>
                      {action && <div><dt>Action</dt><dd>{action.action_id}</dd></div>}
                    </dl>
                  </details>
                </div>
                {!entry.restored && action && (
                  <button className="btn" type="button" onClick={() => onRestore(action)}>Put it back</button>
                )}
              </article>
            );
          })}
        </section>
      )}
    </div>
  );
}
