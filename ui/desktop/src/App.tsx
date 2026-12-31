import { ReviewOutcomes } from "./ReviewOutcomes";
import { AiGuard, useGuard } from "./AiGuard";
import { AlertChat, ChatModelSettings } from "./AlertChat";
import { AlertTreeView } from "./AlertTreeView";
import { reviewEnabled, reviewSummary, scoringSummary } from "./state/scoring";
import { useEffect, useRef, useState } from "react";
import {
  getSnapshot,
  setAssessmentsHidden,
  minimizeToTray,
  removeFirewallRule,
  restoreQuarantine,
  resumeProcess,
  rollbackContainment,
} from "./ipc/bridge";
import { formatRollbackBanner, RollbackRejectedError } from "./ipc/errors";
import type {
  AlertRecord,
  ContainmentLedgerRecord,
  DesktopSnapshot,
  IpcRollbackError,
} from "./ipc/types";
import { explainAlert, explainResponse } from "./state/explain";
import { formatRisk, pendingLedgerRollback } from "./state/alerts";
import {
  actionForQuarantine,
  actionsForAlert,
  ledgerTargetLabel,
  rollbackCommandFor,
  rollbackLabel,
} from "./state/containment";
import {
  disconnectedBannerText,
  disconnectedBannerTitle,
  isServiceDisconnected,
  RETRY_CONNECTION_LABEL,
  SNAPSHOT_POLL_MS,
} from "./state/connection";
import { needsYou, providerInfo, type GuardView } from "./state/guard";
import { restorableEntries, vaultLabel } from "./state/quarantine";

type Tab = "guard" | "dashboard" | "alerts" | "quarantine" | "settings";

export default function App() {
  const [tab, setTab] = useState<Tab>("guard");
  const [snapshot, setSnapshot] = useState<DesktopSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rollbackError, setRollbackError] = useState<IpcRollbackError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const guard = useGuard();
  const waiting = guard.view?.guard?.cases.filter(needsYou).length ?? 0;

  // Older polls and rollback replies can arrive after a privacy change.
  // Only snapshots from the current visibility setting may replace it.
  // Odd versions mean the native preference change is still pending.
  const visibilityVersion = useRef(0);
  const [visibilityError, setVisibilityError] = useState(false);
  const [savingVisibility, setSavingVisibility] = useState(false);

  async function changeVisibility(hidden: boolean) {
    if (visibilityVersion.current % 2) return;
    visibilityVersion.current++;
    setSavingVisibility(true);
    try {
      setSnapshot(await setAssessmentsHidden(hidden));
      setVisibilityError(false);
    } catch {
      setVisibilityError(true);
    } finally {
      visibilityVersion.current++;
      setSavingVisibility(false);
    }
  }

  async function refresh() {
    const version = visibilityVersion.current;
    if (version % 2) return;
    try {
      const next = await getSnapshot();
      if (version !== visibilityVersion.current) return;
      setSnapshot(next);
      setError(null);
    } catch {
      if (version !== visibilityVersion.current) return;
      setSnapshot(null);
      setError("Unable to refresh local service status.");
    }
  }

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, SNAPSHOT_POLL_MS);
    return () => window.clearInterval(timer);
  }, []);

  async function run(action: () => Promise<{ detail?: string; snapshot?: DesktopSnapshot } | DesktopSnapshot>) {
    const version = visibilityVersion.current;
    try {
      const result = await action();
      const current = version === visibilityVersion.current && version % 2 === 0;
      if ("snapshot" in result && result.snapshot) {
        if (current) setSnapshot(result.snapshot);
        setNotice(result.detail ?? null);
      } else {
        if (current) setSnapshot(result as DesktopSnapshot);
      }
      setError(null);
      setRollbackError(null);
    } catch (err) {
      if (err instanceof RollbackRejectedError) {
        setNotice(null);
        setRollbackError(err.toIpcError());
        setError(null);
        return;
      }
      setRollbackError(null);
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  function rollbackAction(action: ContainmentLedgerRecord) {
    const command = rollbackCommandFor(action);
    if (command === "resume_process") {
      return run(() => resumeProcess(action.action_id));
    }
    if (command === "remove_firewall_rule") {
      return run(() => removeFirewallRule(action.action_id));
    }
    if (command === "restore_quarantine") {
      return run(() => restoreQuarantine(action.action_id));
    }
    if (command === "rollback_containment") {
      return run(() => rollbackContainment(action.action_id));
    }
    return Promise.resolve();
  }

  const pillClass = snapshot?.tray_state ?? "disconnected";

  return (
    <div className="app">
      <header className="app-header">
        <div className="brand">
          <span>◇</span> 403
        </div>
        <div className="product">AI PC SECURITY</div>
        <div className={`pill ${pillClass}`}>
          {snapshot?.protection_label ?? (error ? "Unavailable" : "Loading")}
        </div>
      </header>

      <nav className="tabs" aria-label="Console">
        {(
          [
            ["guard", "AI guard"],
            ["dashboard", "Dashboard"],
            ["alerts", "Alerts & Rollback"],
            ["quarantine", "Quarantine Vault"],
            ["settings", "Privacy"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            aria-current={tab === id ? "page" : undefined}
            onClick={() => setTab(id)}
          >
            {label}
            {id === "guard" && waiting > 0 && (
              <span className="count" aria-label={`${waiting} need you`}>{waiting}</span>
            )}
          </button>
        ))}
      </nav>

      {rollbackError ? (
        <p className="error" role="alert">
          {formatRollbackBanner(rollbackError)}
        </p>
      ) : null}
      {visibilityError && (
        <p className="error" role="alert">
          Could not confirm assessment visibility. Retry in Privacy before sharing your screen.
        </p>
      )}
      {error ? <p className="error">{error}</p> : null}
      {notice ? <p className="banner">{notice}</p> : null}
      {isServiceDisconnected(snapshot) ? (
        <section className="panel disconnected-banner" role="alert">
          <h2>{disconnectedBannerTitle()}</h2>
          <p className="meta">{disconnectedBannerText(snapshot)}</p>
          <div className="actions">
            <button className="primary" type="button" onClick={() => void refresh()}>
              {RETRY_CONNECTION_LABEL}
            </button>
          </div>
        </section>
      ) : null}

      {tab !== "guard" && waiting > 0 ? (
        <p className="error" role="alert">
          The AI guard stopped something that needs you.{" "}
          <button className="ghost" type="button" onClick={() => setTab("guard")}>Look at it</button>
        </p>
      ) : null}
      {tab === "guard" ? <AiGuard {...guard} /> : null}
      {tab === "dashboard" && snapshot ? (
        <Dashboard snapshot={snapshot} onTray={() => run(() => minimizeToTray())} />
      ) : null}
      {tab === "alerts" && snapshot ? (
        <Alerts snapshot={snapshot} hideAssessments={savingVisibility || !!snapshot.assessments_hidden} onRollback={(action) => void rollbackAction(action)} />
      ) : null}
      {tab === "quarantine" && snapshot ? (
        <Quarantine
          snapshot={snapshot}
          onRestore={(actionId) => run(() => restoreQuarantine(actionId))}
        />
      ) : null}
      {tab === "settings" && snapshot ? <Settings snapshot={snapshot} guard={guard.view} saving={savingVisibility}
          onHide={(hidden) => void changeVisibility(hidden)} /> : null}
    </div>
  );
}

function Dashboard({
  snapshot,
  onTray,
}: {
  snapshot: DesktopSnapshot;
  onTray: () => void;
}) {
  const active = snapshot.containment_actions.filter((action) => action.status === "active");
  return (
    <>
      <dl className="status-grid" aria-label="Service status">
        <div>
          <dt>SERVICE</dt>
          <dd>{snapshot.connected ? snapshot.service_name : "Not connected"}</dd>
        </div>
        <div>
          <dt>PIPE</dt>
          <dd>{snapshot.pipe_name}</dd>
        </div>
        <div>
          <dt>LEARNING MODE</dt>
          <dd>
            {snapshot.learning_mode
              ? `${Math.ceil(snapshot.learning_remaining_secs / 3600)}h remaining`
              : "Off"}
          </dd>
        </div>
        <div>
          <dt>ALERTS</dt>
          <dd>{snapshot.alert_count}</dd>
        </div>
      </dl>
      <section className="panel">
        <h2>Local scoring</h2>
        <p className={snapshot.scoring_health?.last_score_failed ? "banner" : "meta"} role="status">
          {scoringSummary(snapshot)}
        </p>
        {reviewEnabled(snapshot) && (
          <>
            <h2>Local AI review</h2>
            <p className={snapshot.review_health?.state === "stopped" ? "banner" : "meta"}>
              {reviewSummary(snapshot)}
            </p>
            <ReviewOutcomes snapshot={snapshot} />
          </>
        )}
      </section>
      <section className="panel">
        <h2>Live shield</h2>
        <p className="meta">
          Tray state is {snapshot.tray_state.replaceAll("_", " ")}.
          Active budget {snapshot.ram_budget_mb} MB
          {snapshot.window_mode === "hidden_to_tray" ? " (tray)" : ""}.
          {active.length > 0
            ? ` ${active.length} containment action${active.length === 1 ? "" : "s"} can be rolled back.`
            : ""}
        </p>
        <div className="actions">
          <button className="ghost" type="button" onClick={onTray}>
            Minimize to tray
          </button>
        </div>
      </section>
    </>
  );
}

function ProcessChain({ alert }: { alert: AlertRecord }) {
  const chain = alert.lineage;
  if (!chain || chain.length < 2 || chain.length > 20 || chain.at(-1) !== alert.image_name) {
    return null;
  }
  return (
    <>
      <details className="process-chain">
        <summary>
          Process chain <span>· {chain.length} observed at alert time</span>
        </summary>
        <ol aria-label="Observed processes from ancestor to alert">
          {chain.map((name, index) => (
            <li key={index}>
              <bdi>{name}</bdi>
              {index === chain.length - 1 && <small>Alert process</small>}
            </li>
          ))}
        </ol>
      </details>
      <AlertTreeView key={alert.event_id} alert={alert} />
    </>
  );
}

function Alerts({
  hideAssessments,
  snapshot,
  onRollback,
}: {
  hideAssessments: boolean;
  snapshot: DesktopSnapshot;
  onRollback: (action: ContainmentLedgerRecord) => void;
}) {
  return (
    <>
      <section className="panel">
        <h2>Containment ledger</h2>
        <p className="meta">
          1-click rollback is keyed by ledger action_id on {snapshot.pipe_name}.
        </p>
        {snapshot.containment_actions.map((action) => (
          <article className="ledger-row" key={action.action_id}>
            <header>
              <strong>{action.action_id}</strong>
              <span>{action.status.replaceAll("_", " ")}</span>
            </header>
            <p className="meta">
              {action.action_kind.replaceAll("_", " ")} · {ledgerTargetLabel(action)}
            </p>
            <p className="meta">
              Recorded {action.timestamp_utc}
              {action.rollback_at_utc ? ` · rolled back ${action.rollback_at_utc}` : ""}
            </p>
            {rollbackCommandFor(action) ? (
              <div className="actions">
                <button
                  className="primary"
                  type="button"
                  onClick={() => onRollback(action)}
                >
                  {rollbackLabel(action)}
                </button>
              </div>
            ) : null}
          </article>
        ))}
      </section>
      <section className="panel">
        <h2>Alerts and 1-click rollback</h2>
        {hideAssessments && (
          <p className="meta">AI assessments are hidden. Change visibility in Privacy.</p>
        )}
        {snapshot.incidents.map((incident) => {
          const pending = pendingLedgerRollback(incident, snapshot.containment_actions);
          const related = actionsForAlert(snapshot.containment_actions, incident.alert.id);
          const explanation = explainAlert(incident.alert);
          return (
            <article className="incident" key={incident.alert.id}>
              <header>
                <strong>
                  {incident.alert.image_name ?? "unknown"} · PID {incident.alert.pid ?? "—"}
                </strong>
                <span>{formatRisk(incident)}</span>
              </header>
              <p>{explanation.what}</p>
              <p>{explainResponse(related)}</p>
              <p><strong>What to do:</strong> {explanation.advice}</p>
              <p className="meta">
                Technical detail: {incident.alert.summary} ({incident.alert.rule_id})
              </p>
              <ProcessChain alert={incident.alert} />
              {hideAssessments ? null : incident.tier2_verdict && incident.tier2_summary ? (
                <aside className="advisory" aria-label="Local AI assessment">
                  <strong>Local AI · {incident.tier2_verdict}</strong>
                  <p><bdi>{incident.tier2_summary}</bdi></p>
                  <small>Advisory only. Review the original alert before acting.</small>
                </aside>
              ) : null}
              {hideAssessments ? null : <AlertChat alert={incident.alert} related={related} />}
              {related.map((action) => (
                <p className="meta" key={action.action_id}>
                  Ledger {action.action_id} · {action.action_kind.replaceAll("_", " ")} ·{" "}
                  {action.status.replaceAll("_", " ")}
                </p>
              ))}
              <div className="actions">
                {related
                  .filter((action) => rollbackCommandFor(action) !== null)
                  .map((action) => (
                    <button
                      className={pending?.action_id === action.action_id ? "primary" : "ghost"}
                      type="button"
                      key={action.action_id}
                      onClick={() => onRollback(action)}
                    >
                      {rollbackLabel(action)}
                    </button>
                  ))}
              </div>
            </article>
          );
        })}
      </section>
    </>
  );
}

function Quarantine({
  snapshot,
  onRestore,
}: {
  snapshot: DesktopSnapshot;
  onRestore: (actionId: string) => void;
}) {
  const pending = restorableEntries(snapshot.quarantine);
  return (
    <section className="panel">
      <h2>Quarantine vault</h2>
      <p className="meta">{snapshot.vault_dir} · SYSTEM-only DACLs · AES-256-GCM</p>
      {snapshot.quarantine.map((entry) => {
        const action = actionForQuarantine(snapshot.containment_actions, entry);
        return (
          <article className="vault-row" key={entry.id}>
            <header>
              <strong>{entry.original_path}</strong>
              <span>{vaultLabel(entry)}</span>
            </header>
            <p className="meta">
              SHA-256 {entry.sha256} · {entry.vault_path}
              {action ? ` · ${action.action_id}` : ""}
            </p>
            {!entry.restored && action ? (
              <div className="actions">
                <button
                  className="primary"
                  type="button"
                  onClick={() => onRestore(action.action_id)}
                >
                  Restore
                </button>
              </div>
            ) : null}
          </article>
        );
      })}
      {pending.length === 0 ? <p className="banner">No isolated files remain.</p> : null}
    </section>
  );
}

function Settings({ snapshot, guard, saving, onHide }: {
  snapshot: DesktopSnapshot;
  guard: GuardView | null;
  saving: boolean;
  onHide: (hidden: boolean) => void;
}) {
  const chosen = guard?.choice && providerInfo(guard.choice.provider);
  const online = chosen?.hosted && guard?.guard?.settings.enabled;
  return (
    <section className="panel">
      <h2>Privacy</h2>
      {(reviewEnabled(snapshot) || snapshot.assessments_hidden || saving) && (
        <div className="assessment-preference">
          <label>
            <input type="checkbox" checked={!!snapshot.assessments_hidden} disabled={saving}
              aria-describedby="assessment-help" onChange={(event) => onHide(event.currentTarget.checked)} />
            Hide AI assessments for this session
          </label>
          <p className="meta" id="assessment-help">
            Hides AI verdicts and summaries until you uncheck this box or restart the app.
            Original alerts and rollback controls stay visible. Local review continues if enabled.
          </p>
        </div>
      )}
      <dl className="status-grid">
        <div>
          <dt>SENT FROM THIS PC</dt>
          <dd>{online ? `Evidence about suspicious programs, to ${chosen.name}` : "Nothing"}</dd>
        </div>
        <div>
          <dt>SCORING</dt>
          <dd>
            {scoringSummary(snapshot)}
          </dd>
        </div>
        {reviewEnabled(snapshot) && (
          <div>
            <dt>AI REVIEW</dt>
            <dd>{reviewSummary(snapshot)}</dd>
          </div>
        )}
      </dl>
      <p className="banner">
        403's rules and detection model work offline. Only the AI guard can send something, and only if you
        chose an online AI for it: the command, file details and actions of a suspicious program. Models on this
        PC send nothing. 403 downloads only the chat model, and only if you ask for it.
      </p>
      <ChatModelSettings />
    </section>
  );
}
