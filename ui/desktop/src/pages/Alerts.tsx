import { useState } from "react";
import { AlertChat } from "../AlertChat";
import { AlertTreeView } from "../AlertTreeView";
import type { AlertRecord, ContainmentLedgerRecord, DesktopSnapshot, IncidentRecord } from "../ipc/types";
import { useScene } from "../scene";
import { formatRisk, pendingLedgerRollback } from "../state/alerts";
import { actionsForAlert, actionText, ledgerTargetLabel, rollbackCommandFor, rollbackLabel } from "../state/containment";
import { alertTitle, explainAlert, explainResponse } from "../state/explain";
import { clock } from "../state/time";

type Undo = (action: ContainmentLedgerRecord) => void;

const LEVELS: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const VERDICTS: Record<string, string> = {
  malicious: "The AI thinks it is harmful",
  suspicious: "The AI finds it suspicious",
  benign: "The AI thinks it is harmless",
};

function level(severity: string): string {
  return LEVELS[severity.toLowerCase()] ?? severity;
}

export function Alerts({ hideAssessments, snapshot, onRollback }: {
  hideAssessments: boolean;
  snapshot: DesktopSnapshot;
  onRollback: Undo;
}) {
  useScene("alerts", "watching");
  const { incidents, containment_actions: actions } = snapshot;
  const [picked, setPicked] = useState<number | "actions" | null>(null);
  const shown = incidents.find(({ alert }) => alert.id === picked) ?? incidents[0];
  const ledger = picked === "actions" || !shown;
  const newest = [...actions].sort((a, b) => b.timestamp_utc.localeCompare(a.timestamp_utc));

  return (
    <div className="page alerts">
      <h1>{incidents.length ? "Alerts" : "No alerts"}</h1>
      {incidents.length === 0 && actions.length === 0
        ? <p className="lead">When a program does something suspicious, 403 explains it here in plain words.</p>
        : (
          <div className="split">
            <ul className="list" aria-label="Alerts">
              {incidents.map(({ alert }) => (
                <li key={alert.id}>
                  <button type="button" aria-current={!ledger && shown?.alert.id === alert.id ? "true" : undefined}
                    onClick={() => setPicked(alert.id)}>
                    <span className={`dot ${alert.severity.toLowerCase()}`} />
                    <span><bdi>{alertTitle(alert)}</bdi><small>{level(alert.severity)} · {clock(alert.timestamp_utc)}</small></span>
                  </button>
                </li>
              ))}
              {actions.length > 0 && (
                <li className="all">
                  <button type="button" aria-current={ledger ? "true" : undefined} onClick={() => setPicked("actions")}>
                    <span><span>Everything 403 did</span><small>{actions.length} {actions.length === 1 ? "action" : "actions"}</small></span>
                  </button>
                </li>
              )}
            </ul>
            {ledger
              ? <Actions actions={newest} onRollback={onRollback} />
              : <Incident key={shown.alert.id} incident={shown} actions={actions} hideAssessments={hideAssessments} onRollback={onRollback} />}
          </div>
        )}
    </div>
  );
}

function Actions({ actions, onRollback }: { actions: readonly ContainmentLedgerRecord[]; onRollback: Undo }) {
  return (
    <section className="glass" aria-label="Everything 403 did">
      <h2>Everything 403 did</h2>
      {actions.map((action) => (
        <article className="row ledger-row" key={action.action_id}>
          <div>
            <p><bdi>{actionText(action)}</bdi></p>
            <p className="meta">
              {clock(action.timestamp_utc)}
              {action.status === "rolled_back" && ` · Undone${action.rollback_at_utc ? ` ${clock(action.rollback_at_utc)}` : ""}`}
            </p>
          </div>
          {rollbackCommandFor(action) && (
            <button className="btn small" type="button" onClick={() => onRollback(action)}>{rollbackLabel(action)}</button>
          )}
        </article>
      ))}
    </section>
  );
}

function Incident({ incident, actions, hideAssessments, onRollback }: {
  incident: IncidentRecord;
  actions: ContainmentLedgerRecord[];
  hideAssessments: boolean;
  onRollback: Undo;
}) {
  const { alert } = incident;
  const pending = pendingLedgerRollback(incident, actions);
  const related = actionsForAlert(actions, alert.id);
  const undoable = related.filter((action) => rollbackCommandFor(action) !== null);
  const explanation = explainAlert(alert);
  const verdict = incident.tier2_verdict;
  return (
    <article className="glass incident" aria-label={alertTitle(alert)}>
      <p className="stamp">
        <span className={alert.severity.toLowerCase()}>{level(alert.severity)}</span>
        <time dateTime={alert.timestamp_utc}>{clock(alert.timestamp_utc)}</time>
      </p>
      <h2><bdi>{alertTitle(alert)}</bdi></h2>
      <p>{explanation.what}</p>
      <h3>What 403 did</h3>
      <p>{explainResponse(related)}</p>
      {undoable.length > 0 && (
        <div className="actions">
          {undoable.map((action) => (
            <button className={pending?.action_id === action.action_id ? "btn cold" : "btn"} type="button"
              key={action.action_id} onClick={() => onRollback(action)}>{rollbackLabel(action)}</button>
          ))}
        </div>
      )}
      <h3>What you can do</h3>
      <p>{explanation.advice}</p>
      {!hideAssessments && verdict && incident.tier2_summary && (
        <aside className="advisory" aria-label="Local AI assessment">
          <strong>{VERDICTS[verdict] ?? `The AI says: ${verdict}`}</strong>
          <p><bdi>{incident.tier2_summary}</bdi></p>
          <small>An AI on this PC wrote this, and it can be wrong.</small>
        </aside>
      )}
      {hideAssessments
        ? <p className="meta">AI assessments are hidden. You can show them again in Settings.</p>
        : <AlertChat alert={alert} related={related} />}
      <Technical incident={incident} related={related} />
    </article>
  );
}

function Technical({ incident, related }: { incident: IncidentRecord; related: readonly ContainmentLedgerRecord[] }) {
  const { alert } = incident;
  return (
    <details className="technical">
      <summary>Technical details</summary>
      <dl className="program">
        <div><dt>Program</dt><dd><bdi>{alert.image_name ?? "unknown"}</bdi></dd></div>
        <div><dt>Process ID</dt><dd>{alert.pid ?? "unknown"}</dd></div>
        <div><dt>Seen</dt><dd className="words"><bdi>{alert.summary}</bdi></dd></div>
        <div><dt>Rule</dt><dd>{alert.rule_id}</dd></div>
        <div><dt>Score</dt><dd className="words">{formatRisk(incident)}</dd></div>
        {related.map((action) => (
          <div key={action.action_id}>
            <dt>{action.status === "active" ? "Action" : "Undone"}</dt>
            <dd><bdi>{action.action_id} · {ledgerTargetLabel(action)}</bdi></dd>
          </div>
        ))}
      </dl>
      <ProcessChain alert={alert} />
    </details>
  );
}

function ProcessChain({ alert }: { alert: AlertRecord }) {
  const chain = alert.lineage;
  if (!chain || chain.length < 2 || chain.length > 20 || chain.at(-1) !== alert.image_name) return null;
  return (
    <>
      <div className="process-chain">
        <h3>What started it</h3>
        <ol aria-label="Programs that led to the alert, first to last">
          {chain.map((name, index) => (
            <li key={index}>
              <bdi>{name}</bdi>
              {index === chain.length - 1 && <small>This alert</small>}
            </li>
          ))}
        </ol>
      </div>
      <AlertTreeView key={alert.event_id} alert={alert} />
    </>
  );
}
